// SPDX-License-Identifier: GPL-2.0-only
use super::*;

impl SocketService<'_> {
    pub(super) fn dispatch_operation(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
        out: &mut [u8],
        now: &mut impl FnMut() -> u64,
    ) -> Option<CallOutcome> {
        // A redirected descriptor takes precedence over its numeric stream or
        // console alias. Only an unmatched request reaches the next lookup.
        for dispatch in [Self::dispatch_local, Self::dispatch_descriptor, Self::dispatch_stdio] {
            match dispatch(self, request, effects)? {
                CallOutcome::Unhandled => {}
                result @ (CallOutcome::Complete(_) | CallOutcome::Park
                    | CallOutcome::AwaitTcpConnect | CallOutcome::Again) => return Some(result),
            }
        }
        let DescriptorRequest { nr, fd, c, process, body, packages, .. } = *request;
        let DescriptorTarget { alias, file_fd, .. } = request.descriptor;
        let result = match nr {
            MEMFD_CREATE => self.files.create_memfd(body, request.b),
            SELECT => return self.select_descriptors(request, effects),
            POLL => return self.poll_descriptors(request, effects),
            EPOLL_CTL | EPOLL_PWAIT => return self.epoll_call(request, effects),
            CONNECT => return self.connect_socket(request),
            SOCKET => return self.open_socket(request),
            BIND | LISTEN => return self.configure_listener(request),
            ACCEPT => return self.accept_socket(request, effects),
            GETSOCKOPT => return self.get_socket_option(request, effects),
            SETSOCKOPT => return self.set_socket_option(request),
            GETDENTS64 => return self.list_directory(request, effects),
            DUP | FCNTL => return self.descriptor_control(request, effects),
            EPOLL_CREATE1 | EVENTFD2 | PIDFD_OPEN | SOCKETPAIR | PIPE2 => {
                return self.create_event_descriptors(request, effects)
            }
            GETCWD | PRLIMIT64 => return self.process_info(request, effects),
            FLOCK | FSYNC | FDATASYNC | FCHOWN | FCHMOD | FALLOCATE | MAP_TMPFS | FTRUNCATE => {
                return self.file_control(request)
            }
            SYMLINK | RENAME | UNLINKAT | UNLINK | SCRIPT_HEADER | FACCESSAT2 | CHDIR | FCHDIR
            | MKDIR => return self.path_operation(request, effects),
            PREAD | PWRITE => return self.positioned_io(request, effects),
            READLINK => return self.read_link(request, effects),
            UTIMENSAT | UMASK | LSEEK => return self.file_metadata(request),
            OPENAT | NEWFSTATAT => return self.lookup_file(request, effects),
            CLOSE if alias.is_some() => {
                *self.descriptors[process].alias_entry(fd)? = None;
                0
            }
            WRITE if file_fd && c == body.len() as u64 => {
                self.files.write(fd, body).map_or_else(|e| e, |n| n as i64)
            }
            WRITE if matches!(fd, 1 | 2) && body.len() as u64 == c => {
                return self.write_console(request)
            }
            CLOSE if packages.lookup(fd).is_some() => {
                effects.local_close = true;
                if packages.close(fd) {
                    0
                } else {
                    -9
                }
            }
            CLOSE if file_fd => {
                effects.local_close = self.files.directory_name(fd).is_some();
                self.files.close(fd)
            }
            READ if file_fd => {
                match self.files.read(fd, &mut self.reply[8..8 + (c as usize).min(LIMIT)]) {
                    Ok(n) => {
                        effects.copied = n;
                        n as i64
                    }
                    Err(e) => e,
                }
            }
            READ | WRITE | CLOSE | GETSOCKNAME | GETPEERNAME | SHUTDOWN => {
                return self.stream_operation(request, effects, out, now)
            }
            _ => -38,
        };
        Some(CallOutcome::Complete(result))
    }

    pub(super) fn dispatch_local(
        &mut self,
        request: &DescriptorRequest,
        effects: &mut ReplyEffects,
    ) -> Option<CallOutcome> {
        let DescriptorRequest { nr, fd, b, c, process, body, .. } = *request;
        let StreamTarget { index, .. } = request.stream;
        let DescriptorTarget { is_local, .. } = request.descriptor;
        let result = match nr {
            MKNODAT => self.files.make_fifo(fd, body, c as u32),
            OPENAT if self.fifo_open[self.endpoint_index].is_some() => {
                let handle = self.fifo_open[self.endpoint_index]?;
                if !self.files.blocking_fifo(handle) {
                    self.fifo_open[self.endpoint_index] = None;
                    -9
                } else if self.files.fifo_open_ready(handle) {
                    self.fifo_open[self.endpoint_index] = None;
                    handle as i64
                } else {
                    return Some(CallOutcome::Park);
                }
            }
            READ if b & MSG_PEEK != 0 && is_local => {
                let n = self.events.peek(fd, &mut self.reply[8..8 + (c as usize).min(LIMIT)]);
                effects.copied = n.max(0) as usize;
                n
            }
            READ if b & MSG_PEEK != 0
                && self.streams.get(index).is_none_or(|s| s.client.is_none()) =>
            {
                -88
            }
            IOCTL if b == FIONREAD => {
                let n = match self.unread_bytes(request) {
                    Ok(n) => n,
                    Err(errno) => return Some(CallOutcome::Complete(errno)),
                };
                self.reply.get_mut(8..12)?.copy_from_slice(&n.to_ne_bytes());
                effects.copied = size_of::<i32>();
                0
            }
            IOCTL if b == FIOASYNC => self.events.set_async(fd, c != 0),
            IOCTL => -25,
            FCNTL if b == F_SETOWN => self.events.set_async_owner(fd, c, self.process_id(process)),
            SOCKET
                if (crate::shared_memory_mappings::guest_memory_layout::LAUNCH.auxiliary.has_fork_group()
                    || crate::shared_memory_mappings::guest_memory_layout::LAUNCH.container)
                    && fd == 1
                    && c == 0
                    && b & !(SOCK_CLOEXEC | SOCK_NONBLOCK) == 1 =>
            {
                self.events.unix_socket(b & !1)
            }
            BIND | CONNECT if self.events.private_port(fd).is_some() => -22,
            BIND | CONNECT if is_local => self.unix_address_call(nr, fd, body),
            GETSOCKNAME | GETPEERNAME if is_local => {
                match self.events.local_address(fd, nr == GETPEERNAME, &mut self.reply[8..]) {
                    Ok(n) => {
                        effects.copied = n;
                        0
                    }
                    Err(e) => e,
                }
            }
            SHUTDOWN if is_local => self.events.local_shutdown(fd, b),
            LISTEN if is_local => self.events.local_listen(fd, b),
            ACCEPT if is_local => {
                let accepted = self.events.local_accept(fd, c);
                if accepted == -11 {
                    return Some(CallOutcome::would_block(self.events.nonblocking(fd)));
                }
                if accepted >= 0 && b != 0 {
                    effects.copied = self
                        .events
                        .local_address(accepted as u64, true, &mut self.reply[8..])
                        .ok()?;
                }
                accepted
            }
            NEWFSTATAT
                if fd as i32 == -100
                    && matches!(c, 0 | 0x100)
                    && self.events.unix_mode(body).is_some() =>
            {
                let (index, mode) = self.events.unix_mode(body)?;
                effects.copied = STAT_BYTES;
                crate::open_files::OpenFiles::owned_stat(
                    &mut self.reply[8..8 + effects.copied],
                    crate::open_files::socket_inode(index),
                    0o140000 | mode,
                    0,
                )
            }
            CHOWN => self.files.chown_path(body, b as u32, c as u32),
            CHMOD => self
                .files
                .chmod_path(body, b as u32)
                .unwrap_or_else(|| self.events.unix_chmod(body, b as u32)),
            _ => return Some(CallOutcome::Unhandled),
        };
        Some(CallOutcome::Complete(result))
    }

    fn unread_bytes(&self, request: &DescriptorRequest<'_>) -> Result<i32, i64> {
        if request.descriptor.is_local {
            return self.events.unread_bytes(request.fd);
        }
        let LocalConnectionState::Connected(link) = request.stream.state else { return Err(-25); };
        let stream = self.streams.get(request.stream.index).ok_or(-9i64)?;
        stream.incoming.unread_bytes(&link.stream()).ok_or(-5)
    }

    fn unix_address_call(&mut self, nr: u64, fd: u64, body: &[u8]) -> i64 {
        let path = body.strip_prefix(&[1, 0]).and_then(|p| {
            // Pathname sockets use the first NUL as terminator. Callers
            // may pass sizeof(sockaddr_un), including trailing padding.
            if p.len() > UNIX_ADDRESS_BYTES - 2 {
                return None;
            }
            let end = p.iter().position(|&byte| byte == 0).unwrap_or(p.len());
            p.starts_with(b"/").then_some(&p[..end])
        });
        let Some(path) = path else { return -22 };
        let mut image = [0; 256];
        let mut mounted = [0; 256];
        let (path, _) = match self.files.resolve_path(path, nr == CONNECT, &mut image, &mut mounted) {
            Ok(path) => path,
            Err(errno) => return -errno,
        };
        if nr == CONNECT {
            let result = self.events.unix_connect(fd, path);
            if result == 0 {
                self.notified.fill(true);
            }
            result
        } else {
            match self.files.unix_socket_mode(path) {
                Ok(mode) => self.events.unix_bind(fd, path, mode),
                Err(e) => e,
            }
        }
    }
}

#[test]
fn unix_socket_uses_the_same_name_for_bind_connect_and_unlink() {
    static BUFFERS: SocketBuffers = SocketBuffers::new();
    let mut service = SocketService::new(&BUFFERS);
    service.files = crate::open_files::OpenFiles::with_test_links(&[(b"/alias", b"/tmp")]);
    let listener = service.events.unix_socket(0) as u64;
    let client = service.events.unix_socket(0) as u64;
    assert_eq!(service.unix_address_call(BIND, listener, b"\x01\0/alias/test.sock"), 0);
    assert_eq!(service.events.local_listen(listener, 1), 0);
    assert_eq!(service.unix_address_call(CONNECT, client, b"\x01\0/tmp/test.sock"), 0);
    assert_eq!(service.events.unix_unlink(b"/tmp/test.sock"), Some(0));
}
