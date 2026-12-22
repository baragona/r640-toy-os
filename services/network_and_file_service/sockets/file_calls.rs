// SPDX-License-Identifier: GPL-2.0-only
use super::*;

impl SocketService<'_> {
    pub(super) fn list_directory(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { fd, c, process, packages, .. } = *request;
        let StreamTarget { listener_fd, .. } = request.stream;
        let result = {
            use crate::open_descriptions::DescriptorPool;
            let pids: Option<[u32; PROCESS_TABLES]> = (self.files.directory_name(fd)
                == Some(b"/proc"))
            .then(|| core::array::from_fn(|table| self.process_id(table)));
            let mut aliases = packages.descriptor_numbers();
            aliases.sort_unstable();
            let end = crate::open_files::HIGH_FILE_FDS.end;
            let descriptors = (0..end).chain(aliases.into_iter().filter(|&n| n >= end)).map(|n| {
                (
                    n,
                    self.descriptors[process].contains(n, listener_fd, &self.streams)
                        || self.events.descriptor_flag(n).is_some()
                        || packages.cloexec(n).is_some(),
                )
            });
            match self.files.directory_entries(
                fd,
                &mut self.reply[8..8 + (c as usize).min(LIMIT)],
                self.events.named_paths(),
                descriptors,
                pids.as_ref().map_or(&[], |ids| ids.as_slice()),
            ) {
                Ok(n) => {
                    effects.copied = n;
                    n as i64
                }
                Err(e) => e,
            }
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn process_info(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, body, .. } = *request;
        let result = match nr {
            GETCWD if self.files.directory().is_empty() => -2,
            GETCWD if c <= self.files.directory().len() as u64 => -34,
            GETCWD => {
                let directory = self.files.directory();
                effects.copied = directory.len() + 1;
                self.reply[8..8 + directory.len()].copy_from_slice(directory);
                self.reply[8 + directory.len()] = 0;
                effects.copied as i64
            }
            PRLIMIT64 => match resource_limit(fd, b, c, body) {
                Ok(Some(limits)) => {
                    self.reply[8..16].copy_from_slice(&limits[0].to_le_bytes());
                    self.reply[16..24].copy_from_slice(&limits[1].to_le_bytes());
                    effects.copied = RLIMIT_BYTES;
                    0
                }
                Ok(None) => 0,
                Err(errno) => errno,
            },
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn file_control(&mut self, request: &DescriptorRequest) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, body, .. } = *request;
        let result = match nr {
            FLOCK => {
                let (result, released) = self.files.flock(fd, b);
                if released {
                    self.notified.fill(true);
                }
                if result == -11 && b & 4 == 0 {
                    return Some(CallOutcome::Park);
                }
                result
            }
            FSYNC | FDATASYNC => self.files.sync(fd),
            FCHOWN => self.files.fchown(fd, b as u32, c as u32),
            FCHMOD => self.files.fchmod(fd, b as u32),
            FALLOCATE => {
                use crate::file_storage::tmpfs_file_storage::AllocationMode;
                let mode = match body {
                    [0, 0, 0, 0] => AllocationMode::Reserve,
                    [3, 0, 0, 0] => AllocationMode::PunchHoleKeepSize,
                    [16, 0, 0, 0] => AllocationMode::ZeroRange,
                    _ => return Some(CallOutcome::Complete(-95)),
                };
                self.files.allocate(fd, b as i64, c as i64, mode)
            }
            MAP_TMPFS if body.is_empty() => {
                self.files.map_file(self.endpoint_index, fd, b as usize, c, crate::file_storage::is_file_page_mapped)
            }
            FTRUNCATE => self.files.truncate(fd, b),
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn path_operation(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, process, body, .. } = *request;
        let result = match nr {
            SYMLINK => self.files.symlink(fd, body, &self.events),
            RENAME => self.files.rename(body, &self.events),
            UNLINKAT if fd as i32 != -100 => -9,
            UNLINKAT if c == 0x200 => {
                let result = self.files.remove_directory(body, &self.events);
                if result == 0 {
                    use crate::shared_memory_mappings::guest_memory_layout::{
                        fork_vm_endpoint_index, fork_vm_table,
                    };
                    for fork_vm in 0..self.fork_vm_generations.len() {
                        if self.files.process_directory(fork_vm_table(fork_vm)).is_none() {
                            SharedMappings::socket_endpoint(fork_vm_endpoint_index(fork_vm))
                                .own
                                .publish_exec_cwd(b"");
                        }
                    }
                }
                result
            }
            UNLINKAT if c != 0 => -22,
            UNLINKAT | UNLINK => {
                self.events.unix_unlink(body).unwrap_or_else(|| self.files.unlink(body))
            }
            SCRIPT_HEADER => match self
                .files
                .script_header(body, &mut self.reply[8..8 + SCRIPT_BYTES.min(LIMIT)])
            {
                Ok(n) => {
                    effects.copied = n;
                    n as i64
                }
                Err(errno) => errno,
            },
            CHDIR | FCHDIR => {
                let result = if nr == CHDIR {
                    self.files.change_directory(body)
                } else {
                    self.files.change_directory_fd(fd)
                };
                if result == 0 {
                    use crate::shared_memory_mappings::guest_memory_layout::{
                        fork_vm_endpoint_index, fork_vm_table,
                    };
                    if let Some(fork_vm) =
                        (0..self.fork_vm_generations.len()).find(|&w| fork_vm_table(w) == process)
                    {
                        SharedMappings::socket_endpoint(fork_vm_endpoint_index(fork_vm))
                            .own
                            .publish_exec_cwd(self.files.directory());
                    }
                }
                result
            }
            MKDIR => self.files.mkdir(body, b as u32),
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn positioned_io(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, body, .. } = *request;
        let result = match nr {
            PREAD => match self.files.pread(fd, b, &mut self.reply[8..8 + (c as usize).min(LIMIT)])
            {
                Ok(n) => {
                    effects.copied = n;
                    n as i64
                }
                Err(e) => e,
            },
            PWRITE if c == body.len() as u64 => {
                #[cfg(linux_diagnostic)]
                let interrupt =
                    crate::shared_memory_mappings::guest_memory_layout::LAUNCH.auxiliary.has_storage_pair()
                        && self.endpoint_index == 3
                        && self.files.locked_overwrite(fd, b, body);
                let result = self.files.pwrite(fd, b, body);
                #[cfg(linux_diagnostic)]
                if interrupt && result == Ok(body.len()) {
                    // Interrupt the writer after a changed overwrite under a write lock.
                    self.files.drop_process_files();
                    Self::retire_writer();
                    return None;
                }
                result.map_or_else(|e| e, |n| n as i64)
            }
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn read_link(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, c, process, body, .. } = *request;
        let result = match nr {
            READLINK if c == 0 => -22,
            READLINK => {
                let target = body
                    .strip_prefix(b"/proc/")
                    .and_then(|rest| {
                        let slash = rest.iter().position(|&b| b == b'/')?;
                        let table = self.proc_table(process, &rest[..slash])?;
                        Some((table, &rest[slash + 1..]))
                    })
                    .and_then(|(table, suffix)| {
                        if suffix == b"exe" {
                            use core::sync::atomic::Ordering::Acquire;
                            let fork_vm = Self::exec_fork_vm(&self.fork_vm_generations, table)?;
                            let page = SharedMappings::socket_endpoint(
                                guest_memory_layout::fork_vm_endpoint_index(fork_vm),
                            )
                            .socket_control();
                            let program = page.fork_vm_program.load(Acquire);
                            if page.fork_generation.load(Acquire)
                                != self.fork_vm_generations[fork_vm]
                            {
                                return None;
                            }
                            return Some((self.files.program_path(program)?, false));
                        }
                        if suffix == b"cwd" {
                            return self.files.cwd_link(table);
                        }
                        let number = suffix.strip_prefix(b"fd/")?;
                        let fd = if number == b"0" { 0 } else { positive_decimal(number)? };
                        self.files.descriptor_path(table, u64::from(fd))
                    });
                if let Some((path, deleted)) = target {
                    let suffix: &[u8] = if deleted { b" (deleted)" } else { b"" };
                    effects.copied = (path.len() + suffix.len()).min(c as usize).min(LIMIT);
                    let n = path.len().min(effects.copied);
                    self.reply[8..8 + n].copy_from_slice(&path[..n]);
                    self.reply[8 + n..8 + effects.copied]
                        .copy_from_slice(&suffix[..effects.copied - n]);
                    effects.copied as i64
                } else {
                    match self
                        .files
                        .link_target(body, &mut self.reply[8..8 + (c as usize).min(LIMIT)])
                    {
                        Some(n) => {
                            effects.copied = n;
                            n as i64
                        }
                        None => self.files.readlink(body),
                    }
                }
            }
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn file_metadata(&mut self, request: &DescriptorRequest) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, body, times, packages, timed_path, .. } = *request;
        let result = match nr {
            UTIMENSAT if timed_path && times.is_empty() => -22,
            UTIMENSAT if timed_path && fd as i32 != -100 => -9,
            UTIMENSAT if timed_path && let Some(modified) = self.events.unix_modified(body) =>
                crate::open_files::OpenFiles::set_modified(modified, times),
            UTIMENSAT if timed_path => self.files.update_file_time(fd, Some(body), times),
            UTIMENSAT if b == 0 => self.files.update_file_time(fd, None, body),
            UTIMENSAT => -22,
            UMASK => self.files.umask(fd as u32),
            LSEEK => {
                let package_descriptors = &packages;
                if let Some((index, pos)) = package_descriptors.lookup(fd) {
                    match self.files.package_seek_position(index, pos, b as i64, c) {
                        Ok(end)
                            if package_descriptors.reposition(fd, index, pos, end).is_some() =>
                        {
                            i64::from(end)
                        }
                        Ok(_) => -11,
                        Err(err) => err,
                    }
                } else {
                    self.files.seek(fd, b as i64, c)
                }
            }
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn lookup_file(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, process, body, packages, .. } = *request;
        let result = match nr {
            #[cfg(linux_diagnostic)]
            OPENAT | NEWFSTATAT
                if crate::shared_memory_mappings::guest_memory_layout::LAUNCH.auxiliary.storage_barrier().map(str::as_bytes) == Some(body)
                    && self.endpoint_index == 3 =>
            {
                // Withhold this reply so the writer stays alive holding its transaction.
                self.writer_holds_lock = true;
                #[cfg(not(test))]
                SharedMappings::signal(
                    crate::shared_memory_mappings::guest_memory_layout::CONTENTION_READER_SIGNAL,
                );
                return None;
            }
            OPENAT if let Some(pid) = self.process_directory_id(process, body) => {
                self.files.open_process_directory(pid, c)
            }
            OPENAT if body.starts_with(b"/proc/") && body.ends_with(b"/stat") => {
                match self.process_stat_ids(process, body) {
                    Some((pid, parent)) => self.files.open_process_stat(pid, parent, c),
                    None => -2,
                }
            }
            OPENAT
                if guest_memory_layout::LAUNCH.has_fork_pool()
                    && body.starts_with(b"/proc/")
                    && body.ends_with(b"/cmdline") =>
            {
                let index = body
                    .strip_prefix(b"/proc/")
                    .and_then(|p| p.strip_suffix(b"/cmdline"))
                    .and_then(|name| self.proc_table(process, name))
                    .and_then(|table| {
                        Self::exec_fork_vm(&self.fork_vm_generations, table)
                            .map(|_| self.process_id(table))
                    })
                    .and_then(guest_memory_layout::command_index);
                match index {
                    None => -2,
                    Some(_) if c & !(SOCK_CLOEXEC | 0x8000) != 0 => -13,
                    Some(index) => packages
                        .open(index as u64, c & SOCK_CLOEXEC != 0)
                        .map_or(-24, |fd| fd as i64),
                }
            }
            OPENAT => match process_maps_open(self.process_id(process), fd, body, c)
                .or_else(|| self.files.package_open(fd, body, c))
            {
                Some(Ok(index)) => {
                    packages.open(index, c & SOCK_CLOEXEC != 0).map_or(-24, |fd| fd as i64)
                }
                Some(Err(errno)) => errno,
                None => self
                    .files
                    .create_temp(fd, body, c, b as u32)
                    .unwrap_or_else(|| self.files.open(fd, body, c)),
            },
            NEWFSTATAT | FACCESSAT2 => return self.stat_file(request, effects),
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    fn process_directory_id(&self, caller: usize, path: &[u8]) -> Option<u32> {
        let name = path.strip_prefix(b"/proc/")?;
        let table = self.proc_table(caller, name.strip_suffix(b"/").unwrap_or(name))?;
        Some(self.process_id(table))
    }

    fn process_stat_ids(&self, caller: usize, path: &[u8]) -> Option<(u32, u32)> {
        let name = path.strip_prefix(b"/proc/")?.strip_suffix(b"/stat")?;
        let table = self.proc_table(caller, name)?;
        Some((self.process_id(table), self.descriptors.get(table)?.parent_pid))
    }

    fn stat_file(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { fd, b, c, process, body, packages, .. } = *request;
        // access uses the same lookup as stat, but its mode is not a stat flag
        // and the caller must receive only a status code.
        let access = (request.nr == FACCESSAT2).then_some(c);
        let c = if access.is_some() { 0 } else { c };
        let StreamTarget { listener_fd, .. } = request.stream;
        let DescriptorTarget { pipe, pipe_inode, .. } = request.descriptor;
        let pid = self.process_id(process);
        let directory_pid = self.process_directory_id(process, body).filter(|_| matches!(c, 0 | 0x100));
        let stat_ids = self.process_stat_ids(process, body);
        let out = &mut self.reply[8..8 + STAT_BYTES];
        use crate::open_descriptions::DescriptorPool;
        // Follow numeric proc links through the caller's live fd table.
        let target = body
            .strip_prefix(b"/proc/self/fd/")
            .filter(|s| matches!(c, 0 | 0x100) && s.iter().all(u8::is_ascii_digit))
            .and_then(|s| core::str::from_utf8(s).ok()?.parse::<u16>().ok())
            .map(u64::from);
        let nofollow = c == 0x100;
        let (fd, body, c) = target.map_or((fd, body, c), |n| (n, &[][..], 0x1000));
        let table = &self.descriptors[process];
        let native = table.contains(fd, listener_fd, &self.streams);
        let event = self.events.descriptor_flag(fd).is_some();
        let ret = match packages.lookup(fd) {
            _ if fd as i32 == -100 && matches!(c, 0 | 0x100)
                && let Some((index, mode, modified)) = self.events.unix_metadata(body) =>
            {
                crate::open_files::OpenFiles::modified_stat(
                    out, crate::open_files::socket_inode(index), 0o140000 | mode, 0, modified,
                )
            }
            None if target.is_some()
                && !native
                && !event
                && self.files.descriptor_flag(fd).is_none() =>
            {
                -2
            }
            _ if target.is_some() && nofollow => {
                crate::open_files::OpenFiles::write_stat(out, 5, 0x10000 + fd, 0o120700, 0)
            }
            _ if matches!(c, 0 | 0x100) && let Some((id, parent)) = stat_ids => {
                crate::open_files::OpenFiles::process_stat_metadata(id, parent, out)
            }
            _ if let Some(id) = directory_pid => crate::open_files::OpenFiles::write_stat(
                out, 5, crate::open_files::process_directory_inode(u64::from(id)), 0o40555, 0,
            ),
            // A task directory has one subdirectory per live thread.
            _ if matches!(body, b"/proc/self/task" | b"/proc/self/task/")
                && matches!(c, 0 | 0x100) =>
            {
                let status =
                    crate::open_files::OpenFiles::write_stat(out, 5, pid as u64, 0o40555, 0);
                out[16..24].copy_from_slice(&(2 + u64::from(b as u32)).to_ne_bytes());
                status
            }
            Some((index, _)) if body.is_empty() && c == 0x1000 => {
                if index >= guest_memory_layout::CMDLINE_BASE {
                    crate::open_files::OpenFiles::process_maps_stat(out)
                } else {
                    self.files.package_stat(index as u64, out)
                }
            }
            Some(_) => -22,
            None if target.is_some() && event => match self.events.kind(fd) {
                EventKind::Pipe(inode) => crate::open_files::OpenFiles::pipe_stat(inode, out),
                EventKind::Local => {
                    crate::open_files::OpenFiles::write_stat(out, 5, fd, 0o140600, 0)
                }
                EventKind::Other => crate::open_files::OpenFiles::write_stat(out, 5, fd, 0o600, 0),
            },
            None if target.is_some() && native && fd >= 3 => {
                let socket = fd == listener_fd || table.stream(&self.streams, fd).is_some();
                crate::open_files::OpenFiles::write_stat(
                    out,
                    5,
                    fd,
                    if socket { 0o140600 } else { 0o10600 },
                    0,
                )
            }
            None if body.is_empty()
                && c == 0x1000
                && ((crate::event_loop_descriptors::BASE
                    ..crate::event_loop_descriptors::FD_LIMIT)
                    .contains(&fd)
                    || pipe_inode.is_some()) =>
            {
                pipe_inode.map_or(-9, |inode| crate::open_files::OpenFiles::pipe_stat(inode, out))
            }
            None if pipe.is_some() && c == 0 => {
                crate::open_files::OpenFiles::pipe_stat(self.events.pipe_inode(pipe?)?, out)
            }
            None => self.files.stat(fd, body, c, out),
        };
        if let Some(mode) = access {
            return Some(CallOutcome::Complete(crate::open_files::OpenFiles::access_result(mode, ret, out)));
        }
        if ret == 0 && b & STAT_FILESYSTEM != 0 {
            if let Err(errno) = self.files.statfs(fd, body, out) {
                return Some(CallOutcome::Complete(errno));
            }
            effects.copied = STATFS_BYTES;
        } else if ret == 0 {
            effects.copied = STAT_BYTES;
        }
        Some(CallOutcome::Complete(ret))
    }
}
