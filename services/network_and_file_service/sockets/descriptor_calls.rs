// SPDX-License-Identifier: GPL-2.0-only
use super::*;

impl SocketService<'_> {
    pub(super) fn descriptor_control(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, process, body, packages, .. } = *request;
        let DescriptorTarget { alias, pipe_inode, .. } = request.descriptor;
        let result = match nr {
            FCNTL if self.has_stream_bridge && fd == STREAM_BRIDGE_FD => match b {
                1 | 2 | 4 => 0,
                3 => (2 | SOCK_NONBLOCK) as i64,
                _ => -22,
            },
            FCNTL if matches!(b, 0 | 1030) && self.files.status_flags(fd).is_some() => {
                self.files.duplicate(fd, c, b == 1030)
            }
            DUP if self.files.status_flags(fd).is_some() => self.files.duplicate(fd, 0, false),
            DUP | FCNTL
                if (!LAUNCH.auxiliary.has_stream_writer() || fd == 2)
                    && !crate::shared_memory_mappings::guest_memory_layout::LAUNCH.auxiliary.has_storage_pair()
                    && (matches!(fd, 1 | 2)
                        || (fd == 0
                            && !HAS_INPUT
                            && packages.lookup(fd).is_none()
                            && pipe_inode.is_none()
                            && self.files.status_flags(fd).is_none()))
                    && (nr == DUP || matches!(b, 0 | 1030)) =>
            {
                let minimum = if nr == DUP { 0 } else { c };
                if minimum >= crate::event_loop_descriptors::FD_LIMIT {
                    -22
                } else if let Some(target) =
                    self.descriptors[process].free_alias(minimum, &self.events, &self.files)
                {
                    *self.descriptors[process].alias_entry(target)? = Some(DescriptorEntry {
                        description: fd,
                        cloexec: nr == FCNTL && b == 1030,
                    });
                    target as i64
                } else {
                    -24
                }
            }
            DUP => -9,
            FCNTL if alias.is_some() && b == 1 => i64::from(alias?.cloexec),
            FCNTL if alias.is_some() && b == 2 => {
                self.descriptors[process].alias_entry(fd)?.as_mut()?.cloexec = c & 1 != 0;
                0
            }
            FCNTL if fd <= 2 && self.descriptors[process].stdio[fd as usize].is_none() => -9,
            FCNTL if fd <= 2 => self.standard_flags(process, fd, b, c)?,
            FCNTL if packages.lookup(fd).is_some() => {
                let cloexec = packages.cloexec(fd)?;
                match b {
                    1 => i64::from(cloexec),
                    2 if c <= 1 => {
                        packages.set_cloexec(fd, c != 0)?;
                        0
                    }
                    3 => 0x8000,      // O_RDONLY | O_LARGEFILE on x86-64
                    4 if c == 0 => 0, // F_SETFL(O_RDONLY) clears mutable status flags.
                    _ => -22,
                }
            }
            FCNTL if matches!(b, 5 | 6) && body.len() == FLOCK_BYTES => {
                return self.record_lock(request, effects)
            }
            FCNTL => return self.descriptor_flags(request),
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    fn standard_flags(&mut self, process: usize, fd: u64, b: u64, c: u64) -> Option<i64> {
        let flags = &mut self.descriptors[process].stdio[fd as usize].as_mut()?.flags;
        Some(match b {
            1 => i64::from(*flags & SOCK_CLOEXEC != 0),
            2 => {
                *flags = (*flags & !SOCK_CLOEXEC) | ((c & 1) * SOCK_CLOEXEC);
                0
            }
            3 => {
                self.files
                    .status_flags(fd)
                    .map_or_else(|| i64::from(fd != 0), |value| i64::from(value & !0x800))
                    | (*flags & SOCK_NONBLOCK) as i64
            }
            4 => {
                *flags = (*flags & !SOCK_NONBLOCK) | (c & SOCK_NONBLOCK);
                0
            }
            _ => -22,
        })
    }

    fn record_lock(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { fd, b, body, .. } = *request;
        let mut lock = <[u8; FLOCK_BYTES]>::try_from(body).ok()?;
        let ret = self.files.record_lock(fd, b == 5, &mut lock);
        #[cfg(linux_diagnostic)]
        if crate::shared_memory_mappings::guest_memory_layout::LAUNCH.auxiliary.storage_barrier().is_some()
            && self.endpoint_index == 2
            && b == 6
            && ret == -11
            && self.writer_holds_lock
        {
            self.files.select_process(3)?;
            self.files.drop_process_files();
            self.files.select_process(self.endpoint_index)?;
            self.writer_holds_lock = false;
            Self::retire_writer();
        }
        if ret == 0 && b == 5 {
            self.reply[8..8 + FLOCK_BYTES].copy_from_slice(&lock);
            effects.copied = FLOCK_BYTES;
        }
        Some(CallOutcome::Complete(ret))
    }

    fn descriptor_flags(&mut self, request: &DescriptorRequest) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, process, .. } = *request;
        let StreamTarget { listener_fd, index, outbound, .. } = request.stream;
        let DescriptorTarget { event_fd, redirected_file, file_fd, .. } = request.descriptor;
        let result = match nr {
            FCNTL if event_fd => self.events.fcntl(fd, b, c),
            FCNTL
                if b == 3
                    && (redirected_file
                        || (crate::open_files::FILE_FD
                            ..crate::shared_memory_mappings::guest_memory_layout::PACKAGE_FD)
                            .contains(&fd)
                        || crate::open_files::HIGH_FILE_FDS.contains(&fd)) =>
            {
                self.files.status_flags(fd).map_or(-9, i64::from)
            }
            FCNTL if matches!(b, 3 | 4) => {
                let mode =
                    if fd == listener_fd && !outbound && self.listener != ListenerState::Closed {
                        Some(&mut self.listener_nonblocking)
                    } else {
                        self.streams
                            .get_mut(index)
                            .filter(|s| s.client.is_some() && self.descriptors[process].owns(index))
                            .map(|s| &mut s.nonblocking)
                    };
                match (mode, b) {
                    (Some(flag), 3) => (2 | if *flag { SOCK_NONBLOCK } else { 0 }) as i64,
                    (Some(flag), 4) if c & !(SOCK_NONBLOCK | 0x8000 | 3) == 0 => {
                        *flag = c & SOCK_NONBLOCK != 0;
                        0
                    }
                    (None, _) => -9,
                    _ => -22,
                }
            }
            FCNTL if !matches!(b, 1 | 2) => -22,
            FCNTL => {
                let flag = if file_fd {
                    self.files.cloexec(fd)
                } else if fd == listener_fd && self.listener != ListenerState::Closed {
                    self.descriptors[process].listener.as_mut()
                } else {
                    self.descriptors[process].streams.get_mut(index).and_then(Option::as_mut)
                };
                match (flag, b) {
                    (Some(flag), 1) => i64::from(*flag),
                    (Some(flag), 2) => {
                        *flag = c & 1 != 0;
                        if fd == listener_fd && self.listener == ListenerState::Dialing {
                            self.descriptors[process].streams[DIAL_STREAM_INDEX] = Some(c & 1 != 0);
                        }
                        0
                    }
                    (None, _) => -9,
                    _ => -22,
                }
            }
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn create_event_descriptors(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, .. } = *request;
        let result = match nr {
            EPOLL_CREATE1 => self.events.create(fd),
            PIDFD_OPEN => {
                let target = (0..PROCESS_TABLES).find(|&i| {
                    u64::from(self.process_id(i)) == fd
                        && (i != 0 || self.exited_generation != self.service_generation.max(1))
                });
                self.events.open_process(fd, target, b)
            }
            EVENTFD2 => self.events.counter(fd, b),
            SOCKETPAIR if fd != 1 || c != 0 => -97,
            PIPE2 | SOCKETPAIR => {
                match if nr == PIPE2 { self.events.pipe(b) } else { self.events.socket_pair(b) } {
                    Ok(fds) => {
                        for (dst, fd) in self.reply[8..16].chunks_exact_mut(4).zip(fds) {
                            dst.copy_from_slice(&fd.to_le_bytes())
                        }
                        effects.copied = 8;
                        0
                    }
                    Err(e) => e,
                }
            }
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn write_console(&mut self, request: &DescriptorRequest) -> Option<CallOutcome> {
        let body = request.body;
        #[cfg(linux_diagnostic)]
        let fd = request.fd;
        let result = {
            #[cfg(linux_diagnostic)]
            {
                let expected = crate::file_storage::package::EXPECTED_STDOUT;
                if !expected.is_empty() && fd == 1 {
                    let start = self.stdout_check.0;
                    let end = start.saturating_add(body.len());
                    self.stdout_check.1 &= expected.get(start..end) == Some(body);
                    self.stdout_check.0 = end;
                }
                if fd == 2 {
                    let available = &STARTUP_STDERR[self.startup_stderr_len..];
                    let n = available.len().min(body.len());
                    for (dst, &byte) in available.iter().zip(body) {
                        dst.store(byte, Relaxed);
                    }
                    self.startup_stderr_len += n;
                }
                let stream = (fd - 1) as usize;
                for &byte in body {
                    if self.console_len[stream] == 256 {
                        self.console[stream].copy_within(1.., 0);
                        self.console_len[stream] -= 1;
                    }
                    self.console[stream][self.console_len[stream]] = byte;
                    self.console_len[stream] += 1;
                }
            }
            body.len() as i64
        };
        Some(CallOutcome::Complete(result))
    }

    // Only drop the caller's ownership after installing the replacement.
    // Poll releases the connection once its last owner has gone.
    fn release_socket_number(&mut self, process: usize, fd: u64, listener_fd: u64) {
        if fd == listener_fd {
            self.release_listener(process);
        }
        if let Some(index) = SocketStream::index(&self.streams, fd) {
            self.descriptors[process].streams[index] = None;
        }
        if let Some(alias) = self.descriptors[process].alias_entry(fd) {
            *alias = None;
        }
    }

    pub(super) fn replace_descriptor(
        &mut self,
        request: &DescriptorRequest,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, process, packages, stream_writer, .. } = *request;
        let StreamTarget { listener_fd, .. } = request.stream;
        let DescriptorTarget { alias, pipe_inode, is_local, standard, .. } = request.descriptor;
        let result = match nr {
            DUP2 if standard != StandardTarget::Closed && fd == b && fd < 3 => fd as i64,
            DUP2 if !stream_writer
                && (b >= crate::event_loop_descriptors::SOCKET_END
                    || (guest_memory_layout::PACKAGE_FD
                        ..crate::event_loop_descriptors::PROVISIONAL_END).contains(&b))
                && packages.lookup(fd).is_some() =>
            {
                if fd == b {
                    fd as i64
                } else {
                    let result = packages.duplicate_at(fd, b, c != 0).unwrap_or(-9);
                    if result >= 0 {
                        self.events.close(b);
                        self.files.close(b);
                        self.release_socket_number(process, b, listener_fd);
                    }
                    result
                }
            }
            // Only a stream bridge may use its reserved descriptor.
            DUP2 if !stream_writer
                && (STREAM_FDS.contains(&b)
                    || (!LAUNCH.auxiliary.has_stream_writer() && b == STREAM_BRIDGE_FD)
                    || (CONSOLE_ALIAS_BASE..crate::open_files::FILE_FD).contains(&b))
                && self.files.status_flags(fd).is_some() =>
            {
                let result = self.files.redirect_low(fd, b, c != 0)?;
                if fd != b {
                    self.events.close(b);
                    self.release_socket_number(process, b, listener_fd);
                }
                result
            }
            DUP2 => 'duplicate: {
                let pipe = !stream_writer && pipe_inode.is_some();
                let unix = !stream_writer
                    && is_local
                    && self.events.private_port(fd).is_none()
                    && (b < 3 || b == LISTENER || STREAM_FDS.contains(&b));
                let fork_vm = (0
                    ..crate::shared_memory_mappings::guest_memory_layout::MAX_FORK_VMS_PER_BANK)
                    .any(|w| {
                        crate::shared_memory_mappings::guest_memory_layout::fork_vm_table(w)
                            == process
                    });
                let mut flags = c;
                let backing = if unix
                    || (pipe
                        && (b < 3
                            || (guest_memory_layout::PACKAGE_FD
                                ..crate::event_loop_descriptors::FD_LIMIT)
                                .contains(&b)
                            || (fork_vm && matches!(b, LISTENER | CLIENT))))
                {
                    let result = self.events.duplicate_at(fd, b, c != 0);
                    if result < 0 || fd == b {
                        break 'duplicate result;
                    }
                    if b >= 3 {
                        self.release_socket_number(process, b, listener_fd);
                        if b >= crate::event_loop_descriptors::BASE { packages.close(b); }
                        self.files.close(b);
                        break 'duplicate result;
                    }
                    DescriptorBacking::Event
                } else if !stream_writer && b == 0 && packages.redirect_stdin(fd).is_some() {
                    DescriptorBacking::Package
                } else if !stream_writer && b < 3 && self.files.status_flags(fd).is_some() {
                    self.files.redirect_low(fd, b, false)?;
                    flags |= u64::from(self.files.status_flags(b)?) & !SOCK_CLOEXEC;
                    DescriptorBacking::File
                } else if b < 3 && alias.is_some_and(|alias_entry| alias_entry.description == b) {
                    DescriptorBacking::Console
                } else {
                    break 'duplicate -9;
                };
                self.descriptors[process].replace_standard(
                    b,
                    Some(StandardDescriptor { backing, flags }),
                    packages,
                    &mut self.files,
                    &mut self.events,
                );
                b as i64
            }
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn duplicate_event(&mut self, request: &DescriptorRequest) -> Option<CallOutcome> {
        let DescriptorRequest { process, packages, .. } = *request;
        let DescriptorTarget { event_copy, .. } = request.descriptor;
        let result = {
            let (source, minimum, cloexec) = event_copy?;
            let standard =
                (minimum..3).find(|&n| self.descriptors[process].stdio[n as usize].is_none());
            let target = standard.or_else(|| {
                self.descriptors[process].free_alias(minimum, &self.events, &self.files)
            });
            if minimum >= crate::event_loop_descriptors::FD_LIMIT {
                -22
            } else if let Some(target) = target {
                let result = self.events.duplicate_at(source, target, cloexec);
                if result >= 0 && target < 3 {
                    let flags = if cloexec { SOCK_CLOEXEC } else { 0 };
                    self.descriptors[process].replace_standard(
                        target,
                        Some(StandardDescriptor { backing: DescriptorBacking::Event, flags }),
                        packages,
                        &mut self.files,
                        &mut self.events,
                    );
                }
                result
            } else {
                -24
            }
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn read_event(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest {
            fd, c, packages, ancillary, receive_cloexec, receive_message, ..
        } = *request;
        // Plain read(0) leaves both bytes and rights queued. recvmsg can
        // collect control data even when its payload buffer is empty.
        if c == 0 && !receive_message && request.descriptor.is_local {
            return Some(CallOutcome::Complete(0));
        }
        let result = {
            let packet = self.events.packet_options(fd);
            let credentials = packet.filter(|_| receive_message);
            let overhead = if matches!(credentials, Some((true, Some(_)))) { 32 } else { 0 };
            let mut rights = [0; crate::shared_memory_mappings::guest_memory_layout::RIGHTS_LIMIT];
            let room = if receive_message {
                ancillary.saturating_sub(overhead + 16) as usize / 4
            } else {
                0
            };
            let count = room.min(rights.len());
            let (used, truncated) = self.events.take_rights(
                &mut self.files,
                packages,
                fd,
                receive_cloexec,
                &mut rights[..count],
            );
            let n = self.events.read(fd, &mut self.reply[8..8 + (c as usize).min(LIMIT)]);
            // A consumed record frees the sender even if it carried no bytes.
            // EOF and empty stream reads release no capacity.
            let consumed = matches!(packet, Some((_, Some(_)))) && n >= 0;
            let drained = n > 0 && (request.descriptor.is_local || request.descriptor.pipe_inode.is_some());
            if consumed || drained { self.notified.fill(true); }
            effects.copied = n.max(0) as usize;
            // The local queue reserves space for this trailer.
            if let (0.., Some((true, Some(pid)))) = (n, credentials) {
                let data = sender_credentials(pid);
                self.reply[8 + effects.copied..8 + effects.copied + data.len()]
                    .copy_from_slice(&data);
                effects.copied += data.len();
            }
            for number in &rights[..used] {
                self.reply[8 + effects.copied..12 + effects.copied]
                    .copy_from_slice(&number.to_le_bytes());
                effects.copied += 4;
            }
            if used != 0 || truncated {
                self.reply[8 + effects.copied..].split_at_mut(2).0
                    .copy_from_slice(&[used as u8, if truncated { RIGHTS_TRUNCATED } else { 0 }]);
                effects.copied += 2;
            }
            n
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn dispatch_stdio(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, c, process, body, packages, stream_writer, .. } = *request;
        let DescriptorTarget { pipe_inode, is_local, inetd_fd, standard, .. } = request.descriptor;
        let result = match nr {
            READ if standard == StandardTarget::Open(DescriptorBacking::File) => {
                match self.files.read(fd, &mut self.reply[8..8 + (c as usize).min(LIMIT)]) {
                    Ok(n) => {
                        effects.copied = n;
                        n as i64
                    }
                    Err(errno) => errno,
                }
            }
            WRITE
                if standard == StandardTarget::Open(DescriptorBacking::File)
                    && c == body.len() as u64 =>
            {
                self.files.write(fd, body).map_or_else(|e| e, |n| n as i64)
            }
            CLOSE if standard != StandardTarget::Other => {
                self.descriptors[process].replace_standard(
                    fd,
                    None,
                    packages,
                    &mut self.files,
                    &mut self.events,
                );
                0
            }
            GETPEERNAME | GETSOCKNAME if inetd_fd && self.streams[0].client.is_none() => {
                return Some(CallOutcome::Park)
            }
            READ if HAS_INPUT && fd == 0 => {
                let remaining = &STDIN[self.stdin_position..];
                effects.copied = remaining.len().min(c as usize);
                self.reply[8..8 + effects.copied].copy_from_slice(&remaining[..effects.copied]);
                self.stdin_position += effects.copied;
                effects.copied as i64
            }
            READ if (stream_writer && fd == 0)
                || (!stream_writer && self.has_stream_bridge && fd == STREAM_BRIDGE_FD) =>
            {
                let n = self
                    .stream_bridge
                    .read(stream_writer, &mut self.reply[8..8 + (c as usize).min(LIMIT)]);
                if n == -11 && stream_writer {
                    return Some(CallOutcome::Park);
                }
                if n >= 0 {
                    effects.copied = n as usize;
                    self.notified.fill(true);
                }
                n
            }
            WRITE
                if (stream_writer && matches!(fd, 1 | 2))
                    || (!stream_writer && self.has_stream_bridge && fd == STREAM_BRIDGE_FD) =>
            {
                let n = self.stream_bridge.write(stream_writer, body);
                if n == -11 && stream_writer {
                    return Some(CallOutcome::Park);
                }
                self.notified.fill(true);
                n
            }
            CLOSE | SHUTDOWN
                if !stream_writer && self.has_stream_bridge && fd == STREAM_BRIDGE_FD =>
            {
                self.stream_bridge.half_close(false);
                self.notified.fill(true);
                0
            }
            LSEEK if pipe_inode.is_some() || is_local || (stream_writer && fd < 3) => -29, // ESPIPE
            _ if stream_writer
                && !(matches!(nr, GETCWD | PRLIMIT64)
                    || fd < 3
                        && (nr == FCNTL || nr == NEWFSTATAT && body.is_empty() && c == 0x1000)) =>
            {
                -9
            }
            _ => return Some(CallOutcome::Unhandled),
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn dispatch_descriptor(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, process, body, packages, .. } = *request;
        let StreamTarget { listener_fd, owns_listener, outbound, extra, .. } = request.stream;
        let DescriptorTarget {
            pipe_inode,
            event_fd,
            redirected_pipe,
            is_local,
            standard,
            event_copy,
            ..
        } = request.descriptor;
        let result = match nr {
            BIND | LISTEN | ACCEPT | CLOSE | FCNTL | GETSOCKNAME | SETSOCKOPT
                if fd == listener_fd
                    && !outbound
                    && !extra
                    && !owns_listener
                    && !is_local
                    && pipe_inode.is_none() =>
            {
                -9
            }
            CLOSE | READ | WRITE | FCNTL | DUP | LSEEK if standard == StandardTarget::Closed => -9,
            NEWFSTATAT if standard == StandardTarget::Closed && body.is_empty() && c == 0x1000 => {
                -9
            }
            DUP2 => return self.replace_descriptor(request),
            OPENAT | DUP | FCNTL if event_copy.is_some() => return self.duplicate_event(request),
            // Stdio owns descriptor flags and closes every backing handle.
            CLOSE if (event_fd || redirected_pipe) && fd >= 3 => self.events.close(fd),
            FCNTL
                if (redirected_pipe || (fd < 3 && is_local)) && !(fd < 3 && matches!(b, 1 | 2)) =>
            {
                self.events.fcntl(fd, b, c)
            }
            READ if event_fd || redirected_pipe => return self.read_event(request, effects),
            SENDMSG if is_local && c < body.len() as u64 => {
                let (payload, rights) = body.split_at(c as usize);
                let pid = self.process_id(process);
                let n =
                    self.events.send_rights(&mut self.files, packages, fd, payload, pid, rights);
                if n >= 0 {
                    self.notified.fill(true);
                }
                n
            }
            WRITE if event_fd || redirected_pipe => {
                if c != body.len() as u64 {
                    -22
                } else {
                    let n = self.events.write_from(fd, body, self.process_id(process));
                    if n >= 0 {
                        self.notified.fill(true);
                    }
                    n
                }
            }
            _ => return Some(CallOutcome::Unhandled),
        };
        Some(CallOutcome::Complete(result))
    }
}
