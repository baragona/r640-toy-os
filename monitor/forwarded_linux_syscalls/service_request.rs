// SPDX-License-Identifier: GPL-2.0-only
//! Encode checked guest arguments and record the expected reply before publication.
use super::*;

/// One in-flight encoding. Only the reply plan survives publication.
struct ServiceRequest {
    args: [u64; 4],
    packet: [u8; HEADER + LIMIT],
    size: usize,
    expected: PendingReply,
}

impl ServiceRequest {
    fn new(args: [u64; 4]) -> Self {
        Self { args, packet: [0; HEADER + LIMIT], size: HEADER, expected: PendingReply::Scalar }
    }

    fn marshal_cwd(&mut self, ram: &GuestRam) -> Option<i32> {
        let [nr, a, b, _] = self.args;
        let capacity = b.min(LIMIT as u64) as usize;
        if capacity >= 2 && !ram.user_range(a as usize, capacity, true) {
            Some(14)
        } else {
            self.args = [nr, 0, 0, capacity as u64];
            self.expected = PendingReply::buffer(OutputLayout::Bytes, a as usize, capacity);
            None
        }
    }

    fn marshal_ioctl(&mut self, ram: &GuestRam) -> Option<i32> {
        let [_, _, b, c] = self.args;
        self.args[3] = 0;
        if b == FIONREAD {
            let Ok(dst) = usize::try_from(c) else { return Some(14); };
            let len = size_of::<i32>();
            if !ram.user_range(dst, len, true) { return Some(14); }
            self.expected = PendingReply::buffer(OutputLayout::Fixed, dst, len);
            return None;
        }
        if ioctl_reads_int(b) {
            let mut input = [0; size_of::<u32>()];
            ram.copy_in(c as usize, &mut input).map(|()| {
                self.args[3] = u64::from(u32::from_ne_bytes(input));
            }).err()
        } else { None }
    }

    fn marshal_timestamps(&mut self, ram: &GuestRam) -> Option<i32> {
        let [nr, a, b, c] = self.args;
        let (times, path) = self.packet[HEADER..].split_at_mut(32);
        self.args = [nr, a, u64::from(b != 0), 0];
        self.size += times.len();
        let sample = if c != 0 {
            ram.copy_in(c as usize, times)
        } else if let Some((seconds, nanos)) = crate::tsc_ticks::clock(0) {
            for ts in times.chunks_exact_mut(16) {
                ts[..8].copy_from_slice(&seconds.to_ne_bytes());
                ts[8..].copy_from_slice(&nanos.to_ne_bytes());
            }
            Ok(())
        } else {
            Err(38)
        };
        sample.and_then(|()| {
            if b != 0 { self.size += copy_cstr(ram, b as usize, path)? - 1; }
            Ok(())
        }).err()
    }

    fn marshal_allocation(&mut self, option: u64) -> Option<i32> {
        let [nr, a, b, c] = self.args;
        self.args = [nr, a, c, option]; // fd, offset, length
        self.size += 4;
        self.packet[HEADER..self.size].copy_from_slice(&(b as u32).to_le_bytes());
        None
    }

    fn marshal_path_pair(&mut self, ram: &GuestRam) -> Option<i32> {
        let [nr, dir, a, b] = self.args;
        self.args = [nr, dir, 0, 0];
        [a, b].into_iter().try_for_each(|ptr| {
            self.size += copy_cstr(ram, ptr as usize, &mut self.packet[self.size..])?;
            Ok(())
        }).err()
    }

    fn marshal_path(&mut self, ram: &GuestRam, gpr: &[u64; 15], option: u64, threads: u32) -> Option<i32> {
        let [nr, _, b, c] = self.args;
        let (format, stat_bytes) = match gpr[0] {
            137 => (STAT_FILESYSTEM, STATFS_BYTES),
            332 => (STAT_EXTENDED, STATX_BYTES),
            _ => (0, STAT_BYTES),
        };
        if format == STAT_EXTENDED && (gpr[3] & !0x1900 != 0 || gpr[9] & 0x80000000 != 0) {
            Some(22)
        } else if nr == READLINK && option != 0 && !ram.user_range(c as usize, option.min(LIMIT as u64) as usize, true) {
            Some(14)
        } else if nr == NEWFSTATAT && !ram.user_range(c as usize, stat_bytes, true) {
            Some(14)
        } else {
            match copy_cstr(ram, b as usize, &mut self.packet[HEADER..]) {
                Err(errno) => Some(errno),
                Ok(len) => {
                    self.size = HEADER + len - 1;
                    self.args[2] = if matches!(nr, CHOWN | FACCESSAT2 | MEMFD_CREATE) { option } else if matches!(nr, OPENAT | MKDIR | CHMOD) { option & 0o777 } else { 0 };
                    if nr == READLINK {
                        let capacity = option.min(LIMIT as u64) as usize;
                        self.args[3] = capacity as u64;
                        self.expected = PendingReply::buffer(OutputLayout::Bytes, c as usize, capacity);
                    } else if nr == NEWFSTATAT {
                        self.args[2] = u64::from(threads) | format;
                        self.args[3] = option;
                        self.expected = PendingReply::buffer(OutputLayout::Fixed, c as usize, stat_bytes);
                    }
                    None
                }
            }
        }
    }

    fn marshal_select(&mut self, ram: &GuestRam, gpr: &[u64; 15]) -> Option<Result<(), i32>> {
        let [nr, a, b, c] = self.args;
        let ptr = [b as usize, c as usize, gpr[9] as usize];
        let timeout = gpr[7] as usize;
        let bytes = a.div_ceil(64) as usize * 8;
        let error = if ptr.iter().any(|&p| p != 0 && bytes != 0 && !ram.user_range(p, bytes, true))
        {
            Some(14)
        } else {
            let mut sets: SelectSets = [[0; FD_SET_BYTES]; 2];
            let used = a.div_ceil(8) as usize;
            for (set, p) in sets.iter_mut().zip(ptr) {
                if p != 0 && used != 0 && !ram.read(p, &mut set[..used]) {
                    return Some(Err(14));
                }
                if a % 8 != 0 { set[used - 1] &= (1 << (a % 8)) - 1; }
            }
            let units = if nr == SELECT { 1_000_000 } else { 1_000_000_000 };
            let deadline = match wait_deadline(ram, timeout, units) {
                Ok(value) => value,
                Err(errno) => return Some(Err(errno)),
            };
            self.args = [SELECT, word(&sets[0], 0)?, word(&sets[1], 0)?, deadline];
            if bytes > 8 {
                for set in &sets {
                    self.packet[self.size..self.size + bytes - 8].copy_from_slice(&set[8..bytes]);
                    self.size += bytes - 8;
                }
            }
            self.expected = PendingReply::Select {
                ptr,
                requested: sets, bytes,
            };
            None
        };
        Some(error.map_or(Ok(()), Err))
    }

    fn marshal_poll(&mut self, ram: &GuestRam, gpr: &[u64; 15]) -> Option<i32> {
        let [nr, a, b, c] = self.args;
        let mask = if nr == PPOLL && gpr[9] != 0 {
            let mut bytes = [0; 8];
            if ram.copy_in(gpr[9] as usize, &mut bytes).is_err() {
                return Some(14);
            }
            Some(u64::from_ne_bytes(bytes))
        } else { None };
        if b > (LIMIT / POLLFD_BYTES) as u64 {
            Some(22)
        } else if !ram.user_range(a as usize, b as usize * POLLFD_BYTES, true) {
            Some(14)
        } else {
            self.args = [
                POLL,
                u64::MAX,
                u64::MAX,
                if nr == PPOLL {
                    match wait_deadline(ram, c as usize, 1_000_000_000) {
                        Ok(value) => value,
                        Err(errno) => return Some(errno),
                    }
                } else {
                    super::super::guest_kernel_local_syscalls::poll_deadline(c as i32, now_ms)
                },
            ];
            self.size += b as usize * POLLFD_BYTES;
            for (i, entry) in self.packet[HEADER..self.size].chunks_exact_mut(POLLFD_BYTES).enumerate() {
                // revents is output-only. Never forward its previous contents.
                ram.read(a as usize + i * POLLFD_BYTES, &mut entry[..6]);
            }
            self.expected = PendingReply::Poll {
                mask,
                dst: a as usize,
                count: b as usize,
            };
            None
        }
    }

    fn marshal_get_socket_option(&mut self, ram: &GuestRam, gpr: &[u64; 15]) -> Option<i32> {
        let (ptr, len) = (gpr[9] as usize, gpr[7] as usize);
        let mut n = [0; 4];
        if !ram.user_range(len, 4, true) || !ram.read(len, &mut n)
            || !ram.user_range(ptr, 4, true)
        {
            Some(14)
        } else {
            self.packet[HEADER..HEADER + 4].copy_from_slice(&n);
            self.size += 4;
            let capacity = (u32::from_ne_bytes(n) as usize).min(4);
            self.expected = PendingReply::buffer(OutputLayout::Fixed, ptr, capacity);
            None
        }
    }

    fn marshal_set_socket_option(&mut self, ram: &GuestRam, gpr: &[u64; 15]) -> Option<i32> {
        // Oversized options carry no payload. The service rejects
        // truncated input before interpreting an option.
        let len = gpr[7] as u32 as usize;
        if len == 0 || len > LIMIT { None } else {
            self.size += len;
            ram.copy_in(gpr[9] as usize, &mut self.packet[HEADER..self.size]).err()
        }
    }

    fn marshal_vectors(&mut self, ram: &GuestRam, gpr: &[u64; 15], option: u64) -> Option<i32> {
        let [nr, a, b, c] = self.args;
        let message = matches!(nr, SENDMSG | RECVMSG);
        let receive = matches!(nr, READV | RECVMSG);
        let mut control = (0, 0);
        let mut rights = [0; RIGHTS_BYTES];
        let mut rights_len = 0;
        let vectors = (|| {
            if !message { return Ok((b as usize, c as usize)); }
            let mut header = [0; 56];
            if !ram.user_range(b as usize, header.len(), receive) || !ram.read(b as usize, &mut header) {
                return Err(14);
            }
            let field = |i: usize| u64::from_ne_bytes(header.as_chunks::<8>().0[i]);
            if receive {
                control = (field(4) as usize, (field(5) as usize).min(CONTROL_BYTES));
                if control.1 != 0 && !ram.user_range(control.0, control.1, true) { return Err(14); }
            } else {
                if field(1) as u32 != 0 { return Err(95); }
                if field(5) != 0 { rights_len = send_rights(ram, field(4) as usize, field(5), &mut rights)?; }
            }
            Ok((field(2) as usize, field(3) as usize))
        })();
        // Reserve the descriptor trailer before choosing a short
        // stream write. Only payload bytes count toward the result.
        let payload = &mut self.packet[HEADER..HEADER + LIMIT - rights_len];
        match vectors.and_then(|(ptr, count)| super::super::guest_kernel_local_syscalls::iovecs::marshal_iovecs(
            ptr, count, nr, payload, |p, n, w| ram.user_range(p, n, w), |p, dst| ram.read(p, dst))) {
            Err(errno) => Some(errno),
            Ok((dst, capacity, truncated)) => {
                let (op, flags) = match nr {
                    RECVMSG => (RECVMSG, u64::from(c as u32) | ((control.1 as u64) << 32)),
                    SENDMSG => {
                        let start = HEADER + capacity;
                        self.packet[start..start + rights_len].copy_from_slice(&rights[..rights_len]);
                        self.size += rights_len;
                        (SENDMSG, u64::from(c as u32) | if truncated { SENDMSG_TRUNCATED } else { 0 })
                    }
                    READV if matches!(gpr[0], PREADV | PREADV2) && option != u64::MAX => (PREAD, option),
                    WRITEV if matches!(gpr[0], PWRITEV | PWRITEV2) && option != u64::MAX => (PWRITE, option),
                    READV => (READ, 0),
                    _ => (WRITE, 0),
                };
                self.args = [op, a, flags, capacity as u64];
                self.expected = match nr {
                    RECVMSG => PendingReply::StreamMessage { header: b as usize, dst, capacity, control },
                    READV => PendingReply::buffer(OutputLayout::Bytes, dst, capacity),
                    _ => { self.size += capacity; PendingReply::buffer(OutputLayout::WriteCount, 0, capacity) }
                };
                None
            }
        }
    }

    fn marshal_epoll_control(&mut self, ram: &GuestRam, gpr: &[u64; 15]) -> Option<i32> {
        self.size += EPOLL_EVENT_BYTES;
        ram.read(gpr[9] as usize, &mut self.packet[HEADER..self.size]);
        None
    }

    fn marshal_epoll_wait(&mut self, ram: &GuestRam, gpr: &[u64; 15]) -> Option<i32> {
        let [_, a, b, c] = self.args;
        let capacity = (c as i32).clamp(0, (LIMIT / EPOLL_EVENT_BYTES) as i32) as usize;
        if !ram.user_range(b as usize, capacity * EPOLL_EVENT_BYTES, true) {
            Some(14)
        } else {
            let timeout = gpr[9] as i32;
            self.args = [
                EPOLL_PWAIT,
                a,
                u64::from(c as u32),
                super::super::guest_kernel_local_syscalls::poll_deadline(timeout, now_ms),
            ];
            self.expected = PendingReply::buffer(OutputLayout::EpollEvents, b as usize, capacity);
            None
        }
    }

    fn marshal_socket_address(&mut self, ram: &GuestRam, option: u64) -> Option<i32> {
        let [nr, a, b, c] = self.args;
        if !ram.user_range(c as usize, 4, true) {
            Some(14)
        } else {
            let mut length = [0; 4];
            ram.read(c as usize, &mut length);
            let capacity = (u32::from_ne_bytes(length) as usize).min(UNIX_ADDRESS_BYTES);
            if !ram.user_range(b as usize, capacity, true) {
                Some(14)
            } else {
                self.expected = PendingReply::Address {
                    dst: b as usize,
                    len: c as usize,
                    capacity,
                };
                self.args = [nr, a, 1, option];
                None
            }
        }
    }

    fn marshal_transfer(&mut self, ram: &GuestRam, gpr: &[u64; 15]) -> Option<Result<(), i32>> {
        let [nr, a, b, c] = self.args;
        let count = usize::try_from(c.min(LIMIT as u64)).ok()?;
        let error = if !ram.user_range(b as usize, count, matches!(nr, READ | PREAD | GETDENTS64)) {
            Some(14)
        } else {
            self.args[2] = match gpr[0] {
                SENDTO | RECVFROM => u64::from(gpr[9] as u32),
                PREAD | PWRITE => gpr[9],
                _ => 0,
            };
            if nr == CONNECT {
                self.expected = PendingReply::Connect;
                self.args[2] = crate::cpu_tables_and_registers::random_word()?;
            }
            self.args[3] = count as u64; // never forward a guest address
            let read = matches!(nr, READ | PREAD | GETDENTS64);
            if read || matches!(nr, WRITE | PWRITE) {
                let layout = if read { OutputLayout::Bytes } else { OutputLayout::WriteCount };
                let next = if c > LIMIT as u64 && matches!(gpr[0], READ | WRITE | PREAD | PWRITE) {
                    let offset = matches!(nr, PREAD | PWRITE).then_some(gpr[9]);
                    if offset.is_none() { self.args[2] = ASK_FILE_CONTINUATION; }
                    Some(TransferProgress { fd: Fd(a), offset, total: c.min(0x7ffff000) as usize, done: 0 })
                } else { None };
                self.expected = PendingReply::Buffer { layout, addr: b as usize, capacity: count, next };
            }
            if !read && count != 0 {
                ram.read(b as usize, &mut self.packet[HEADER..HEADER + count]);
                self.size += count;
            }
            None
        };
        Some(error.map_or(Ok(()), Err))
    }

}

impl SyscallState {
    #[cfg(test)]
    pub fn call(&mut self, ram: &GuestRam, gpr: &mut [u64; 15]) -> Option<bool> {
        self.call_for_thread(ram, gpr, 1)
    }
    pub(crate) fn call_for_thread(&mut self, ram: &GuestRam, gpr: &mut [u64; 15], threads: u32) -> Option<bool> {
        if !core::ptr::eq(self.rpc_endpoints, ram.rpc_endpoints()) { return None; }
        let Some((_, op, layout)) = syscall_spec(gpr[0]) else {
            gpr[0] = (-38i64) as u64;
            return Some(true);
        };
        let (nr, a, b, c, option) = canonical_call(gpr, op, layout);
        let packages = &self.rpc_endpoints.packages().table(self.file_table)?;
        if let Some(answer) = super::super::workload_package::syscall(ram, packages, nr, [a, b, c, option, gpr[7], gpr[8]]) {
            gpr[0] = answer.map_or_else(|e| (-i64::from(e)) as u64, |v| v as u64);
            return Some(true);
        }
        let mut request = ServiceRequest::new([nr, a, b, c]);
        let error = if let Some(record) = record_layout(nr, a, b, c, option) {
            request.args = record.args;
            let len = record.bytes;
            if len > LIMIT || record.output.is_some_and(|p| !ram.user_range(p as usize, len, true))
                || record.input.is_some_and(|p| ram.copy_in(p as usize, &mut request.packet[HEADER..HEADER + len]).is_err())
            {
                Some(14)
            } else {
                if record.input.is_some() { request.size += len; }
                if let Some(dst) = record.output {
                    request.expected = PendingReply::buffer(OutputLayout::Fixed, dst as usize, len);
                }
                None
            }
        } else { match nr {
            28 if c == 4 => {
                gpr[0] = ram
                    .discard(a as usize, b as usize)
                    .err()
                    .map_or(0, |e| (-i64::from(e)) as u64);
                return Some(true);
            }
            MAP_TMPFS if super::super::guest_memory_layout::FILE_PAGES != 0 && a == 0 && b != 0
                && b <= (super::super::guest_memory_layout::FILE_PAGES * super::super::guest_memory::PAGE) as u64
                && matches!(c, 1 | 3) && gpr[9] == 1 && gpr[8] == 0 => {
                request.args = [MAP_TMPFS, gpr[7], b, c];
                request.expected = PendingReply::MapFile { len: b as usize, mapping: FileMapping::Shared(c as u8) };
                None
            }
            // A small PROT_READ | MAP_PRIVATE file fits in one positional read.
            // Publish the snapshot only after stopping peers in finish_mapping.
            MAP_TMPFS if a == 0 && (1..=LIMIT as u64).contains(&b) && c == 1
                && gpr[9] == 2 && gpr[8] == 0 && gpr[7] as i32 >= 0 => {
                request.args = [PREAD, gpr[7], 0, b];
                request.expected = PendingReply::MapFile { len: b as usize, mapping: FileMapping::PrivateCopy };
                None
            }
            // Larger private reads use a frozen copy in the service page pool.
            MAP_TMPFS if a == 0 && b > LIMIT as u64 && b <= (super::super::guest_memory_layout::FILE_PAGES * super::super::guest_memory::PAGE) as u64
                && c == 1 && gpr[9] == 2 && gpr[8] == 0 && gpr[7] as i32 >= 0 => {
                request.args = [MAP_TMPFS, gpr[7], b, PRIVATE_SNAPSHOT];
                request.expected = PendingReply::MapFile { len: b as usize, mapping: FileMapping::Shared(1) };
                None
            }
            9 if gpr[7] as i32 != -1 || gpr[8] != 0 => Some(22),
            9 => {
                gpr[0] = anonymous_mapping(ram, a as usize, b as usize, c, gpr[9])
                    .map_or_else(|e| (-i64::from(e)) as u64, |p| p as u64);
                return Some(true);
            }
            10 | 11 => {
                let (addr, len) = (a as usize, b as usize);
                let code = super::super::guest_memory::HAS_JIT_RESERVATION
                    && (super::super::jit_reservation::BASE..super::super::jit_reservation::BASE + super::super::jit_reservation::MAX_RESERVATION).contains(&addr);
                let result = match (nr, code, c) {
                    (11, true, _) => ram.release_code_range(addr, len),
                    // Staging code cannot publish an executable mapping.
                    (_, true, _) => ram.prepare_code(addr, len, c),
                    (11, false, _) => ram.change_anonymous(addr, len, None),
                    (_, false, 1) => ram.change_anonymous(addr, len, Some(1))
                        .or_else(|_| ram.read_only(addr, len)),
                    (_, false, 0 | 3 | 5 | 7) => ram.change_anonymous(addr, len, Some(c as u8)),
                    _ => Err(22),
                };
                gpr[0] = result.err().map_or(0, |e| (-i64::from(e)) as u64);
                return Some(true);
            }
            GETCWD => request.marshal_cwd(ram),
            IOCTL => request.marshal_ioctl(ram),
            FCNTL => { request.args[3] = u64::from(c as u32); None }
            12 => {
                gpr[0] = ram.program_break(a as usize) as u64;
                return Some(true);
            }
            318 => {
                let n = b.min(256) as usize;
                if c & !3 != 0 {
                    Some(22)
                } else if !ram.user_range(a as usize, n, true) {
                    Some(14)
                } else {
                    let mut done = 0;
                    while done < n {
                        let Some(random) = crate::cpu_tables_and_registers::random_word() else {
                            break;
                        };
                        let size = (n - done).min(8);
                        ram.write(a as usize + done, &random.to_le_bytes()[..size]);
                        done += size;
                    }
                    gpr[0] = if done == 0 && n != 0 {
                        (-11i64) as u64
                    } else {
                        done as u64
                    };
                    return Some(true);
                }
            }
            // Native musl startup uses ARCH_SET_FS for its thread pointer.
            158 if a == 0x1002 && ram.user_range(b as usize, 1, true) => {
                vmx::linux_fs(b)?;
                gpr[0] = 0;
                return Some(true);
            }
            158 => Some(22),
            60 | 231 => return Some(false),
            UTIMENSAT if option == 0 => request.marshal_timestamps(ram),
            FALLOCATE => request.marshal_allocation(option),
            FCHDIR | FLOCK | FCHMOD | FCHOWN | UMASK | FSYNC | FDATASYNC | FTRUNCATE | LSEEK => None,
            RENAME | SYMLINK => request.marshal_path_pair(ram),
            MEMFD_CREATE | OPENAT | MKNODAT | UNLINKAT | NEWFSTATAT | FACCESSAT2 | READLINK | MKDIR | CHMOD | CHOWN | UNLINK | CHDIR => request.marshal_path(ram, gpr, option, threads),
            SELECT | 270 if a > (FD_SET_BYTES * 8) as u64 || (nr == 270 && gpr[8] != 0) => Some(22),
            SELECT | 270 => request.marshal_select(ram, gpr)?.err(),
            PPOLL if gpr[9] != 0 && gpr[7] != 8 => Some(22),
            POLL | PPOLL => request.marshal_poll(ram, gpr),
            GETSOCKOPT => request.marshal_get_socket_option(ram, gpr),
            SETSOCKOPT => request.marshal_set_socket_option(ram, gpr),
            READV | WRITEV if matches!(gpr[0], PREADV2 | PWRITEV2) && gpr[8] != 0 => Some(95),
            // Only the v2 calls accept -1 to use the descriptor's current position.
            READV | WRITEV if matches!(gpr[0], PREADV | PWRITEV) && (option as i64) < 0 => Some(22),
            READV | WRITEV if matches!(gpr[0], PREADV2 | PWRITEV2) && (option as i64) < -1 => Some(22),
            READV | WRITEV | SENDMSG | RECVMSG => request.marshal_vectors(ram, gpr, option),
            DUP2 => { request.args = [nr, a, b, option]; None }
            EPOLL_CTL if !matches!(b, 1 | 3) => None,
            EPOLL_CTL if !ram.user_range(gpr[9] as usize, EPOLL_EVENT_BYTES, false) => Some(14),
            EPOLL_CTL => request.marshal_epoll_control(ram, gpr),
            EPOLL_PWAIT if option != 0 => Some(22), // no temporary signal mask
            EPOLL_PWAIT => request.marshal_epoll_wait(ram, gpr),
            SOCKET | LISTEN | CLOSE | SHUTDOWN | DUP | EVENTFD2 | PIDFD_OPEN | EPOLL_CREATE1 => None,
            ACCEPT if b == 0 => {
                request.args = [ACCEPT, a, 0, option];
                None
            }
            ACCEPT | GETSOCKNAME | GETPEERNAME => request.marshal_socket_address(ram, option),
            BIND | CONNECT if !(2..=UNIX_ADDRESS_BYTES as u64).contains(&c) => Some(22),
            BIND | CONNECT | READ | WRITE | PREAD | PWRITE | GETDENTS64 => request.marshal_transfer(ram, gpr)?.err(),
            _ => Some(38), // ENOSYS
        }};
        if let Some(errno) = error {
            gpr[0] = (-i64::from(errno)) as u64;
            return Some(true);
        }
        if !self.publish(request.args, &mut request.packet[..request.size], request.expected)? {
            gpr[0] = (-11i64) as u64;
        }
        Some(true)
    }
}
