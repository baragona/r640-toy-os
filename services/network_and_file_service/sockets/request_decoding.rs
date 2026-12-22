// SPDX-License-Identifier: GPL-2.0-only
use super::*;

#[derive(Clone, Copy)]
pub(super) struct RequestHeader {
    nr: u64,
    fd: u64,
    b: u64,
    c: u64,
    distinct: bool,
    receive_message: bool,
    short_send: bool,
    ancillary: u64,
    receive_cloexec: bool,
    file_chunks: bool,
    continuation: bool,
}

pub(super) struct PathScratch {
    absolute: [u8; LIMIT],
    image: [u8; 256],
    resolved: [u8; 256],
    target: [u8; 256],
}

impl Default for PathScratch {
    fn default() -> Self {
        Self { image: [0; 256], absolute: [0; LIMIT], resolved: [0; 256], target: [0; 256] }
    }
}

impl PathScratch {
    fn resolve<'r>(
        &'r mut self,
        files: &mut crate::open_files::OpenFiles,
        nr: u64,
        fd: u64,
        c: u64,
        timed_path: bool,
        body: &'r [u8],
    ) -> Result<(u64, &'r [u8], &'r [u8], bool), i64> {
        // utimensat carries two timespecs followed by an optional pathname.
        let (times, body) =
            if timed_path && body.len() >= 32 { body.split_at(32) } else { (&[][..], body) };
        // Linux ignores dirfd for an absolute path. For a relative path, resolve
        // the caller's own open directory before looking up the in-memory file.
        let c = if nr == CHOWN { c >> 32 } else { c };
        let at_path = (timed_path
            || matches!(nr, OPENAT | MKDIR | MKNODAT | UNLINKAT | NEWFSTATAT | FACCESSAT2 | CHMOD | CHOWN))
            && !body.is_empty();
        let mut proc_path = [0; 26];
        let open_dir =
            (at_path && !body.starts_with(b"/")).then(|| files.relative_directory(fd, &mut proc_path)).flatten();
        let fd = if at_path && (body.starts_with(b"/") || open_dir.is_some()) {
            (-100i64) as u64
        } else {
            fd
        };
        if matches!(nr, CHMOD | MKDIR | CHOWN) {
            if !matches!(c, 0 | 0x100) {
                return Err(22);
            }
            if body.is_empty() {
                return Err(2);
            }
            if fd as i32 != -100 {
                return Err(9);
            }
        }
        let directory = files.directory();
        let base_path = open_dir.unwrap_or(directory);
        let relative = !body.is_empty()
            && !body.starts_with(b"/")
            && (matches!(nr, SCRIPT_HEADER | READLINK | UNLINK)
                || at_path && fd as i32 == -100);
        if relative && base_path.is_empty() {
            return Err(2);
        }
        // The selected base is already a directory. Consume leading "./"
        // components without changing which directory owns the lookup.
        let body = if relative { crate::open_files::strip_current_directory(body) } else { body };
        let prefix = if base_path == b"/" { 0 } else { base_path.len() };
        let current_directory = relative && (body.is_empty() || body == b".");
        let too_long = relative
            && (if current_directory { base_path.len() } else { prefix + 1 + body.len() }) > LIMIT;
        let body = if current_directory && !too_long {
            self.absolute[..base_path.len()].copy_from_slice(base_path);
            &self.absolute[..base_path.len()]
        } else if relative && !too_long {
            self.absolute[..prefix].copy_from_slice(&base_path[..prefix]);
            self.absolute[prefix] = b'/';
            self.absolute[prefix + 1..prefix + 1 + body.len()].copy_from_slice(body);
            &self.absolute[..prefix + 1 + body.len()]
        } else {
            body
        };
        let (body, depth) = if !too_long
            && (timed_path || matches!(nr, SCRIPT_HEADER | READLINK | CHMOD | CHOWN)
                || nr == UNLINK
                || (nr == UNLINKAT && fd as i32 == -100 && c == 0)
                || matches!(nr, OPENAT | NEWFSTATAT | FACCESSAT2) && fd as i32 == -100)
        {
            let follow_final = match nr {
                OPENAT => c & 0x20000 == 0 && c & 0xc0 != 0xc0,
                NEWFSTATAT | FACCESSAT2 | CHOWN | UTIMENSAT => c & 0x100 == 0,
                READLINK | UNLINK | UNLINKAT => false,
                _ => true,
            };
            let body = if nr == NEWFSTATAT { files.metadata_path(body) } else { body };
            files.resolve_path(body, follow_final, &mut self.image, &mut self.resolved)?
        } else {
            (body, 0)
        };
        // Follow final links inside the writable mount. Never redirect a
        // pathname into a device, proc descriptor or another mount.
        let follow = nr == OPENAT || matches!(nr, NEWFSTATAT | CHMOD) && c == 0 || nr == FACCESSAT2;
        let body = if follow && !too_long && fd as i32 == -100 {
            match files.follow_link(body, nr == OPENAT, c, &mut self.target, depth) {
                Ok(path) => path,
                Err(errno) => return Err(errno),
            }
        } else {
            body
        };
        Ok((fd, times, body, too_long))
    }
}

impl DescriptorRequest<'_> {
    pub(super) fn validate(&self, header: RequestHeader) -> Result<(), i64> {
        let RequestHeader { distinct, continuation, .. } = header;
        let Self { nr, fd, b, c, body, .. } = *self;
        match nr {
            _ if continuation && !self.can_continue => Err(-9),
            DUP2 if c & !SOCK_CLOEXEC != 0 || (fd == b && (distinct || c != 0)) => Err(-22),
            EPOLL_CREATE1 if c != 0 && b as i32 <= 0 => Err(-22),
            ACCEPT if c & !(SOCK_CLOEXEC | SOCK_NONBLOCK) != 0 => Err(-22),
            EPOLL_CTL if !matches!(b, 1..=3) => Err(-22),
            GETSOCKOPT if body != 4u32.to_le_bytes() => Err(-22),
            SETSOCKOPT if body.len() != 4 => Err(-92),
            FACCESSAT2 if c & !7 != 0 => Err(-22),
            FACCESSAT2 if b & !0x200 != 0 => Err(-38),
            _ if self.too_long => Err(-36),
            _ => Ok(()),
        }
    }
}

impl SocketService<'_> {
    pub(super) fn decode_header(&mut self, p: &[u8]) -> Option<RequestHeader> {
        let (nr, fd, b, c) = (word(p, 0)?, word(p, 1)?, word(p, 2)?, word(p, 3)?);
        let distinct = nr == DUP2 && c & DUP_DISTINCT != 0;
        let c = if distinct { c & !DUP_DISTINCT } else { c };
        let receive_message = nr == RECVMSG;
        let short_send = nr == SENDMSG && b & SENDMSG_TRUNCATED != 0;
        let ancillary = b >> 32;
        let receive_cloexec = b & MSG_CMSG_CLOEXEC != 0;
        let file_chunks =
            matches!(nr, READ | WRITE) && matches!(b, ASK_FILE_CONTINUATION | CONTINUE_FILE_IO);
        let continuation = file_chunks && b == CONTINUE_FILE_IO;
        let b = if file_chunks { 0 } else { b };
        // Validate before folding messages into ordinary stream I/O. The
        // upper half of RECVMSG carries the caller's control buffer capacity.
        let flags = u64::from(b as u32);
        let (nr, b) = match nr {
            SENDMSG if b & !(MSG_DONTWAIT | MSG_NOSIGNAL | MSG_MORE | SENDMSG_TRUNCATED) != 0 => {
                return self.reject(95)
            }
            RECVMSG if flags & !(MSG_DONTWAIT | MSG_CMSG_CLOEXEC) != 0 => return self.reject(95),
            RECVMSG => (READ, flags & MSG_DONTWAIT),
            SENDMSG if c == (p.len() - HEADER) as u64 => (WRITE, flags & MSG_DONTWAIT),
            SENDMSG => (SENDMSG, flags & MSG_DONTWAIT),
            READ if b & !(MSG_DONTWAIT | MSG_PEEK) != 0 => return self.reject(38),
            WRITE if b & !(MSG_DONTWAIT | MSG_NOSIGNAL) != 0 => return self.reject(38),
            WRITE => (WRITE, b & MSG_DONTWAIT),
            _ => (nr, b),
        };
        // Use the same descriptor lookup and status flags as F_SETFL.
        let (nr, b, c) = if nr == IOCTL && b == FIONBIO {
            (FCNTL, 4, if c != 0 { SOCK_NONBLOCK } else { 0 })
        } else {
            (nr, b, c)
        };
        // The service has no automounts. Linux accepts this lookup flag on fstatat.
        const AT_NO_AUTOMOUNT: u64 = 0x800;
        let c = if nr == NEWFSTATAT { c & !AT_NO_AUTOMOUNT } else { c };
        Some(RequestHeader {
            nr,
            fd,
            b,
            c,
            distinct,
            receive_message,
            short_send,
            ancillary,
            receive_cloexec,
            file_chunks,
            continuation,
        })
    }

    pub(super) fn resolve_request<'r>(
        &mut self,
        header: RequestHeader,
        scratch: &'r mut PathScratch,
        body: &'r [u8],
    ) -> Option<DescriptorRequest<'r>> {
        let RequestHeader {
            nr,
            fd,
            b,
            c,
            receive_message,
            short_send,
            ancillary,
            receive_cloexec,
            file_chunks,
            ..
        } = header;
        let listener_fd = self.listener_fd;
        let outbound = (self.listener == ListenerState::Dialing && fd == listener_fd)
            || (fd == self.streams[DIAL_STREAM_INDEX].fd
                && self.streams[DIAL_STREAM_INDEX].client.is_some());
        let stream_writer = LAUNCH.auxiliary.has_stream_writer() && self.endpoint_index == BASE_THREAD_CAPACITY - 1;
        let process = usize::from(
            SharedMappings::socket_endpoint(self.endpoint_index)
                .socket_control()
                .file_table
                .load(core::sync::atomic::Ordering::Acquire),
        );
        let pool = SharedMappings::packages();
        let packages = pool.table(process)?;
        self.files.select_process(process)?;
        self.events.select_process(process)?;
        let timed_path = nr == UTIMENSAT && b == 1;
        let (fd, times, body, too_long) =
            match scratch.resolve(&mut self.files, nr, fd, c, timed_path, body) {
                Ok(path) => path,
                Err(errno) => return self.reject(errno),
            };
        let (fd, stream, descriptor) =
            self.resolve_target(header, fd, process, body, stream_writer, outbound);
        if short_send && self.events.packet_options(fd).is_some() {
            return self.reject(90);
        }
        let can_continue = file_chunks
            && (self.files.regular_tmpfs_handle(fd)
                || (nr == WRITE
                    && descriptor.pipe_inode.is_some()
                    && self.events.waits_for_write(fd)));
        let request = DescriptorRequest {
            nr,
            fd,
            b,
            c,
            process,
            body,
            times,
            packages,
            ancillary,
            receive_cloexec,
            receive_message,
            timed_path,
            stream_writer,
            can_continue,
            too_long,
            stream,
            descriptor,
        };
        Some(request)
    }

    fn resolve_target(
        &mut self,
        header: RequestHeader,
        fd: u64,
        process: usize,
        body: &[u8],
        stream_writer: bool,
        outbound: bool,
    ) -> (u64, StreamTarget, DescriptorTarget) {
        let RequestHeader { nr, b, c, .. } = header;
        let listener_fd = self.listener_fd;
        // Shell process substitution passes an inherited pipe by pathname.
        let pipe = if matches!(nr, OPENAT | NEWFSTATAT) && !stream_writer {
            body.strip_prefix(b"/dev/fd/")
                .filter(|digits| digits.iter().all(u8::is_ascii_digit))
                .and_then(|digits| core::str::from_utf8(digits).ok()?.parse::<u64>().ok())
                .filter(|&source| self.events.pipe_reader(source))
        } else {
            None
        };
        let alias = self.descriptors[process].alias_entry(fd).copied().flatten();
        let standard = match self.descriptors[process].stdio.get(fd as usize) {
            None => StandardTarget::Other,
            Some(None) => StandardTarget::Closed,
            Some(Some(entry)) => StandardTarget::Open(entry.backing),
        };
        // Duplicates share stream state. FD_CLOEXEC and close are descriptor-local.
        let fd = if matches!(nr, WRITE | DUP) || (nr == FCNTL && matches!(b, 3 | 4)) {
            alias.map_or(fd, |alias_entry| alias_entry.description)
        } else {
            fd
        };
        let inetd_fd = LAUNCH.auxiliary.has_stream_writer()
            && !stream_writer
            && matches!(fd, 0 | 1)
            && matches!(
                self.descriptors[process].stdio[fd as usize],
                Some(StandardDescriptor { backing: DescriptorBacking::Console, .. })
            );
        // fd 0 is the bidirectional connected socket in inetd mode.
        let fd = if inetd_fd && matches!(nr, READ | WRITE | FCNTL | GETSOCKNAME | GETPEERNAME) {
            CLIENT
        } else {
            fd
        };
        let index = if outbound {
            DIAL_STREAM_INDEX
        } else {
            SocketStream::index(&self.streams, fd).unwrap_or(usize::MAX)
        };
        let state = self
            .streams
            .get(index)
            .filter(|s| s.client.is_some() && self.descriptors[process].owns(index))
            .map_or(LocalConnectionState::Inactive, |s| s.native);
        let extra = index < DIAL_STREAM_INDEX && self.streams[index].outgoing;
        let redirected_file =
            (3..crate::open_files::FILE_FD).contains(&fd) && self.files.status_flags(fd).is_some();
        let file_fd = redirected_file
            || fd >= crate::open_files::FILE_FD && fd != listener_fd && index == usize::MAX;
        let dial = if extra { index } else { DIAL_STREAM_INDEX };
        let kind = self.events.kind(fd);
        let is_local = kind == EventKind::Local;
        let pipe_inode = match kind {
            EventKind::Pipe(inode) => Some(inode),
            EventKind::Local | EventKind::Other => None,
        };
        let event_fd = is_local
            || fd >= crate::event_loop_descriptors::BASE && self.events.contains(fd);
        let redirected_pipe = fd < crate::event_loop_descriptors::BASE && pipe_inode.is_some();
        let owns_listener = self.descriptors[process].listener.is_some();
        let duplicable =
            pipe_inode.is_some() || (is_local && self.events.private_port(fd).is_none());
        let event_copy = match nr {
            OPENAT if c & !0x80000 == 0 => pipe.map(|source| (source, 0, c != 0)),
            DUP if duplicable => Some((fd, 0, false)),
            FCNTL if duplicable && matches!(b, 0 | 1030) => Some((fd, c, b == 1030)),
            _ => None,
        };
        let stream =
            StreamTarget { listener_fd, owns_listener, index, dial, outbound, extra, state };
        let descriptor = DescriptorTarget {
            alias,
            pipe,
            pipe_inode,
            event_fd,
            redirected_pipe,
            redirected_file,
            file_fd,
            is_local,
            inetd_fd,
            standard,
            event_copy,
        };
        (fd, stream, descriptor)
    }
}
