#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Slow path for Linux syscalls the shim forwards to the monitor (mmap, futex deadlines, socket rights, stat, cpuid, ...).
// Encodes requests to the network and file service; the goal is to shrink this file as work moves into shims and services.
const MAP_FIXED: u64 = 0x10;
// Linux ignores this historical loader flag on both private file and anonymous maps.
pub(super) use super::workload_package::MAP_DENYWRITE;
use super::{
    guest_memory_layout::ReceiveResult,
    guest_memory::{RpcEndpointTable, GuestRam, APPLICATION_ENDPOINTS},
    service_request_encoding::*,
    vmx,
};


pub fn getcpu(ram: &GuestRam, cpu_ptr: usize, node_ptr: usize, vcpu: u32) -> u64 {
    for ptr in [cpu_ptr, node_ptr] {
        if ptr != 0 && !ram.user_range(ptr, size_of::<u32>(), true) { return (-14i64) as u64; }
    }
    for (ptr, value) in [(cpu_ptr, vcpu), (node_ptr, 0)] {
        if ptr != 0 && !ram.write(ptr, &value.to_le_bytes()) { return (-14i64) as u64; }
    }
    0
}

use super::shim_local_syscalls::socket_control_messages::{self, CONTROL_BYTES, RIGHTS_BYTES};
const _: () = assert!(socket_control_messages::RIGHTS_LIMIT == super::guest_memory_layout::RIGHTS_LIMIT);

fn send_rights(ram: &GuestRam, src: usize, len: u64, rights: &mut [u8; RIGHTS_BYTES]) -> Result<usize, i32> {
    socket_control_messages::send_rights(|addr, bytes| ram.copy_in(addr, bytes), src, len, rights)
}

fn receive_control(ram: &GuestRam, control: (usize, usize), trailer: &[u8]) -> Option<(u64, u32)> {
    socket_control_messages::receive_control(|addr, bytes| ram.copy_out(addr, bytes), control, trailer)
}

pub(super) fn read_time_pair(ram: &GuestRam, ptr: usize) -> Result<(u64, u64), i32> {
    super::shim_local_syscalls::read_time_pair(ptr, |addr, bytes| ram.copy_in(addr, bytes))
}

fn wait_deadline(ram: &GuestRam, ptr: usize, units_per_second: u64) -> Result<u64, i32> {
    if ptr == 0 { return Ok(u64::MAX); }
    let (seconds, fraction) = read_time_pair(ram, ptr)?;
    let duration = super::shim_local_syscalls::timeout_ms(seconds, fraction, units_per_second).ok_or(22)?;
    Ok(now_ms().saturating_add(duration))
}

use super::guest_memory::copy_cstr;
use super::shim_local_syscalls::syscall_table;
pub use syscall_table::{exit_route, route, SyscallRoute, SCHED_GETPARAM, SCHED_GETSCHEDULER, SCHED_GETAFFINITY, GETCPU};
use syscall_table::{syscall_spec, canonical_call, WRITEV, PREADV, PWRITEV, PREADV2, PWRITEV2, PPOLL};

pub(super) fn task_call(ram: &GuestRam, g: &[u64; 15]) -> Result<(u64, [u64; 6]), i32> {
    syscall_table::task_call(g, |addr, dst| ram.copy_in(addr, dst))
}

// File-backed mappings have already gone through workload_package::syscall.
fn anonymous_mapping(ram: &GuestRam, addr: usize, len: usize, prot: u64, flags: u64) -> Result<usize, i32> {
    const PRIVATE_ANON: u64 = 0x22;
    const SHARED_ANON: u64 = 0x21;
    const MAP_NORESERVE: u64 = 0x4000;
    const MAP_STACK: u64 = 0x20000;
    // One page-table leaf bank. Smaller failed calls keep synchronous ENOMEM.
    const LARGE_BUFFER: usize = super::guest_memory::PAGE * 512;
    if flags == SHARED_ANON { return ram.map_shared(len, prot); }
    if flags & !(MAP_NORESERVE | MAP_STACK | MAP_FIXED | MAP_DENYWRITE) != PRIVATE_ANON {
        return Err(22);
    }
    // A JIT can reserve a sparse code range separately from the heap.
    if super::guest_memory::HAS_JIT_RESERVATION && prot == 0 && flags == (PRIVATE_ANON | MAP_NORESERVE) && len >= 512 << 20 {
        return ram.reserve_code_range(len);
    }
    if addr == 0 && len == super::guest_memory::PAGE && prot == 7 && flags == PRIVATE_ANON {
        return ram.stage_callback();
    }
    if !matches!(prot, 0 | 1 | 3) { return Err(22); }
    if flags & MAP_FIXED != 0 { return ram.replace_anonymous(addr, len, prot as u8); }
    // Keep inaccessible reservations out of the heap until mprotect.
    // Fall back to ordinary backing if the sparse range table is full.
    if prot == 0 && flags & MAP_NORESERVE != 0 {
        if let Ok(base) = ram.reserve_address_space(addr, len) { return Ok(base); }
    }
    match ram.map_anonymous(len, prot as u8) {
        // A PROT_NONE reservation needs no physical pages.
        Err(12) if prot == 0 => ram.reserve_address_space(addr, len),
        // Use the whole grant before falling back to demand paging for
        // large scratch buffers. Small buffers must fit up front.
        Err(12) if prot == 3 && flags == PRIVATE_ANON && addr == 0 => {
            match ram.fragmented_buffer(len) {
                Err(12) if len >= LARGE_BUFFER => ram.demand_buffer(len),
                result => result,
            }
        }
        result => result,
    }
}

// x86-64-v2 instructions use general registers or the XMM state saved by FXSAVE.
const SSE3: u32 = 1 << 0;
const SSSE3: u32 = 1 << 9;
const CMPXCHG16B: u32 = 1 << 13;
const SSE41: u32 = 1 << 19;
const SSE42: u32 = 1 << 20;
const POPCNT: u32 = 1 << 23;
const V2_FEATURES: u32 = SSE3 | SSSE3 | CMPXCHG16B | SSE41 | SSE42 | POPCNT;
const LAHF_SAHF: u32 = 1;

// Only feature leaves use host bits. AVX and extended register state stay hidden.
pub fn cpuid(leaf: u32, host_ecx: u32) -> [u32; 4] {
    match leaf {
        0 => [
            2,
            u32::from_le_bytes(*b"Genu"),
            u32::from_le_bytes(*b"ntel"),
            u32::from_le_bytes(*b"ineI"),
        ],
        1 => [
            6 << 8,
            0,
            host_ecx & V2_FEATURES,
            (1 << 0) | (1 << 8) | (1 << 15) | (1 << 23) | (1 << 24) | (1 << 25) | (1 << 26),
        ],
        // Legacy Intel descriptors for 32 KiB L1d, 32 KiB L1i and 256 KiB L2.
        2 => [u32::from_le_bytes([1, 0x2c, 0x30, 0x21]), 0, 0, 0],
        0x8000_0000 => [0x8000_0001, 0, 0, 0],
        0x8000_0001 => [0, 0, host_ecx & LAHF_SAHF, (1 << 11) | (1 << 29)],
        _ => [0; 4],
    }
}

// Fixed records share the same request and reply checks. None omits a
// buffer, while Some(0) is a required pointer and must pass validation.
struct RecordLayout {
    args: [u64; 4],
    input: Option<u64>,
    output: Option<u64>,
    bytes: usize,
}

fn record_layout(nr: u64, a: u64, b: u64, c: u64, d: u64) -> Option<RecordLayout> {
    let (args, input, output, bytes) = match nr {
        PRLIMIT64 if c != 0 || d != 0 =>
            ([nr, a, b, u64::from(d != 0)], (c != 0).then_some(c), (d != 0).then_some(d), RLIMIT_BYTES),
        FCNTL if matches!(b, 5 | 6) => ([nr, a, b, 0], Some(c), (b == 5).then_some(c), FLOCK_BYTES),
        5 => ([NEWFSTATAT, a, 0, 0x1000], None, Some(b), STAT_BYTES),
        SOCKETPAIR => ([nr, a, b, c], None, Some(d), 8),
        PIPE2 => ([nr, 0, b, 0], None, Some(a), 8),
        _ => return None,
    };
    Some(RecordLayout { args, input, output, bytes })
}

// Record the output contract before publishing a service request. The
// service can supply bytes and a return value, never a destination.
#[derive(Clone, Copy)]
enum OutputLayout {
    Bytes,
    EpollEvents,
    Fixed,
    Statx,
    WriteCount,
}

// Translate the service's x86-64 stat record. Report only populated
// fields (type, mode, links, uid, gid, inode and size), leaving times unset.
fn statx(stat: &[u8; STAT_BYTES]) -> [u8; 256] {
    let mut out = [0; 256];
    out[..4].copy_from_slice(&0x31fu32.to_le_bytes());
    for (dst, src, n) in [(4, 56, 4), (16, 16, 4), (20, 28, 8), (28, 24, 2), (32, 8, 8), (40, 48, 8)] {
        out[dst..dst+n].copy_from_slice(&stat[src..src+n]);
    }
    for (dst, src) in [(128, 40), (136, 0)] {
        let dev = u64::from_le_bytes(stat[src..src+8].try_into().unwrap());
        let major = (dev >> 8 & 0xfff) | (dev >> 32 & 0xfffff000);
        let minor = (dev & 255) | (dev >> 12 & 0xffffff00);
        out[dst..dst+8].copy_from_slice(&(major | minor << 32).to_le_bytes());
    }
    out
}

impl OutputLayout {
    fn size(self, ret: usize, capacity: usize) -> Option<usize> {
        match self {
            Self::Fixed | Self::Statx => (ret == 0).then_some(capacity),
            _ if ret > capacity => None,
            Self::Bytes => Some(ret),
            Self::EpollEvents => ret.checked_mul(EPOLL_EVENT_BYTES),
            Self::WriteCount => Some(0),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
struct Fd(u64);

// Only multi-packet file transfers need state beyond the current buffer.
#[derive(Clone, Copy)]
struct TransferProgress {
    fd: Fd,
    offset: Option<u64>,
    total: usize,
    done: usize,
}

#[derive(Clone, Copy)]
enum FileMapping {
    Shared(u8),
    PrivateCopy,
}

#[derive(Clone, Copy)]
enum PendingReply {
    Script { rip: u64, path: [u8; SCRIPT_BYTES], len: usize },
    ScriptReady { rip: u64, path: [u8; SCRIPT_BYTES], len: usize, header: [u8; SCRIPT_BYTES], size: usize },
    MapFile { len: usize, mapping: FileMapping },
    Mapped(u64),
    StreamMessage { header: usize, dst: usize, capacity: usize, control: (usize, usize) },
    Scalar,
    Connect,
    Select {
        ptr: [usize; 3],
        requested: SelectSets,
        bytes: usize,
    },
    Poll {
        mask: Option<u64>,
        dst: usize,
        count: usize,
    },
    Address {
        dst: usize,
        len: usize,
        capacity: usize,
    },
    Buffer { layout: OutputLayout, addr: usize, capacity: usize, next: Option<TransferProgress> },
}
impl PendingReply {
    fn buffer(layout: OutputLayout, addr: usize, capacity: usize) -> Self {
        Self::Buffer { layout, addr, capacity, next: None }
    }
}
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
        let extended = gpr[0] == 332;
        if extended && (gpr[3] & !0x1900 != 0 || gpr[9] & 0x80000000 != 0) {
            Some(22)
        } else if nr == READLINK && option != 0 && !ram.user_range(c as usize, option.min(LIMIT as u64) as usize, true) {
            Some(14)
        } else if nr == NEWFSTATAT && !ram.user_range(c as usize, if extended { 256 } else { STAT_BYTES }, true) {
            Some(14)
        } else {
            match copy_cstr(ram, b as usize, &mut self.packet[HEADER..]) {
                Err(errno) => Some(errno),
                Ok(len) => {
                    self.size = HEADER + len - 1;
                    self.args[2] = if matches!(nr, CHOWN | FACCESSAT2) { option } else if matches!(nr, OPENAT | MKDIR | CHMOD) { option & 0o777 } else { 0 };
                    if nr == READLINK {
                        let capacity = option.min(LIMIT as u64) as usize;
                        self.args[3] = capacity as u64;
                        self.expected = PendingReply::buffer(OutputLayout::Bytes, c as usize, capacity);
                    } else if nr == NEWFSTATAT {
                        self.args[2] = u64::from(threads);
                        self.args[3] = option;
                        self.expected = PendingReply::buffer(if extended { OutputLayout::Statx } else { OutputLayout::Fixed }, c as usize, STAT_BYTES);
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
                    super::shim_local_syscalls::poll_deadline(c as i32, now_ms)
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
        match vectors.and_then(|(ptr, count)| super::shim_local_syscalls::iovecs::marshal_iovecs(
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
                super::shim_local_syscalls::poll_deadline(timeout, now_ms),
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

pub struct SyscallState {
    rpc_endpoints: &'static RpcEndpointTable,
    endpoint_index: usize,
    file_table: usize,
    // A blocked syscall yields to the other guests, including on one CPU.
    pending: Option<PendingReply>,
}
fn now_ms() -> u64 {
    crate::tsc_ticks::clock(1).map_or(0, |(s, n)| s * 1000 + n / 1_000_000)
}
impl SyscallState {
    pub const fn new(endpoint_index: usize) -> Self {
        Self::with_rpc_endpoints(endpoint_index, &APPLICATION_ENDPOINTS)
    }
    pub const fn with_rpc_endpoints(endpoint_index: usize, rpc_endpoints: &'static RpcEndpointTable) -> Self {
        Self {
            rpc_endpoints,
            endpoint_index,
            file_table: endpoint_index,
            pending: None,
        }
    }
    pub fn for_fork(&self, endpoint_index: usize) -> Self {
        Self { file_table: self.file_table, ..Self::with_rpc_endpoints(endpoint_index, self.rpc_endpoints) }
    }
    pub fn select_file_table(&mut self, table: usize) -> Option<()> {
        let rpc_endpoint = self.rpc_endpoints.socket_endpoint(self.endpoint_index)?;
        if table >= super::guest_memory_layout::PROCESS_TABLES { return None; }
        if self.pending.is_some() { return None; }
        self.file_table = table;
        rpc_endpoint.socket_control().file_table.store(table as u8, core::sync::atomic::Ordering::Release);
        Some(())
    }
    pub fn publish_file_table(&mut self) -> Option<()> { self.select_file_table(self.file_table) }
    pub fn rpc_endpoints(&self) -> &'static RpcEndpointTable { self.rpc_endpoints }
    pub fn endpoint_index(&self) -> usize { self.endpoint_index }
    pub fn file_table(&self) -> usize { self.file_table }

    // A helper can yield before loading its VMCS. Keep its timeout running
    // even if it never enters ready() before the service sends its reply.
    pub fn waiting_for_service(&self) -> bool {
        if matches!(self.pending, None | Some(PendingReply::Mapped(_) | PendingReply::ScriptReady { .. })) { return false; }
        let Some(mail) = self.rpc_endpoints.socket_endpoint(self.endpoint_index) else { return false; };
        if mail.unread() { return false; }
        if self.needs_clock() { self.rpc_endpoints.set_clock(self.endpoint_index, true); }
        true
    }

    pub fn waiting_endpoint_index(&self) -> Option<usize> {
        self.pending.filter(|r| !matches!(r, PendingReply::ScriptReady { .. })).map(|_| self.endpoint_index)
    }

    pub fn request_script(&mut self, ram: &GuestRam, address: usize, rip: u64) -> Result<(), i32> {
        let mut path = [0; SCRIPT_BYTES];
        let len = copy_cstr(ram, address, &mut path)? - 1;
        if len == 0 { return Err(2); }
        let mut packet = [0; HEADER + SCRIPT_BYTES];
        packet[HEADER..HEADER + len].copy_from_slice(&path[..len]);
        match self.publish([SCRIPT_HEADER, 0, 0, 0], &mut packet[..HEADER + len], PendingReply::Script { rip, path, len }) {
            Some(true) => Ok(()),
            _ => Err(11),
        }
    }

    pub fn script_retry(&self) -> Option<u64> {
        match self.pending { Some(PendingReply::ScriptReady { rip, .. }) => Some(rip), _ => None }
    }

    pub fn take_script(&mut self, f: impl FnOnce(&[u8], &[u8]) -> Result<usize, i32>) -> Option<Result<usize, i32>> {
        let Some(PendingReply::ScriptReady { path, len, header, size, .. }) = self.pending else { return None };
        self.pending = None;
        Some(f(&path[..len], &header[..size]))
    }

    pub fn drain_on_exit(&mut self) -> bool {
        if matches!(self.pending, None | Some(PendingReply::Mapped(_) | PendingReply::ScriptReady { .. })) { self.pending = None; return true; }
        let Some(endpoint) = self.rpc_endpoints.socket_endpoint(self.endpoint_index) else { return false };
        endpoint.cancel_call();
        if endpoint.try_receive(&mut []) == ReceiveResult::Empty { return false; }
        self.pending = None;
        true
    }

    // The overlay exists exactly while this thread owns its pending poll.
    // Completion, cancellation and invalid replies all drop it with the request.
    pub fn poll_mask(&self) -> Option<u64> {
        match self.pending { Some(PendingReply::Poll { mask, .. }) => mask, _ => None }
    }

    pub fn interrupt_wait(&self) {
        if matches!(self.pending, Some(PendingReply::Poll { .. } | PendingReply::Select { .. }
            | PendingReply::Buffer { layout: OutputLayout::EpollEvents, .. })) {
            if let Some(endpoint) = self.rpc_endpoints.socket_endpoint(self.endpoint_index) { endpoint.cancel_call(); }
        }
        if matches!(self.pending, Some(PendingReply::Buffer { layout: OutputLayout::Bytes, next: None | Some(TransferProgress { offset: None, .. }), .. })) {
            if let Some(endpoint) = self.rpc_endpoints.socket_endpoint(self.endpoint_index) { endpoint.interrupt_read(); }
        }
    }

    pub fn needs_clock(&self) -> bool {
        // Any descriptor can alias a stream. Let the service decide whether
        // the operation actually needs a timer, including after dup or fork.
        matches!(self.pending, Some(
            PendingReply::Connect | PendingReply::Poll { .. } | PendingReply::Select { .. } | PendingReply::StreamMessage { .. }
            | PendingReply::Buffer { layout: OutputLayout::EpollEvents | OutputLayout::Bytes | OutputLayout::WriteCount, .. }
        ))
    }

    pub fn mapping_ready(&self) -> bool {
        matches!(self.pending, Some(PendingReply::MapFile { .. }))
            && self.rpc_endpoints.socket_endpoint(self.endpoint_index).is_some_and(|endpoint| endpoint.unread())
    }
    // Called only after stopping the address space and checking the thread
    // incarnation. Keep the result with this thread until its next entry.
    pub fn finish_mapping(&mut self, ram: &GuestRam) {
        let Some(PendingReply::MapFile { len, mapping }) = self.pending else { return };
        if !core::ptr::eq(self.rpc_endpoints, ram.rpc_endpoints()) { return; }
        let Some(endpoint) = self.rpc_endpoints.socket_endpoint(self.endpoint_index) else { return };
        let mut reply = [0; 8 + LIMIT];
        let result = match endpoint.receive(&mut reply) {
            ReceiveResult::Empty => return,
            ReceiveResult::Message(n) if n >= 8 => {
                let ret = word(&reply, 0).unwrap_or_default() as i64;
                let data = &reply[8..n];
                let mapped = match (mapping, ret) {
                    (_, -4095..=-1) if data.is_empty() => Err(-ret as i32),
                    (FileMapping::Shared(prot), 0..) if data.is_empty() =>
                        ram.map_tmpfs(ret as usize, len, prot),
                    (FileMapping::PrivateCopy, 1..) if data.len() == len && ret as usize == len =>
                        ram.map_anonymous(len, 1).and_then(|addr| {
                            if ram.write(addr, data) { Ok(addr) } else {
                                let _ = ram.change_anonymous(addr, len, None);
                                Err(12)
                            }
                        }),
                    _ => Err(5),
                };
                mapped.map_or_else(|e| (-i64::from(e)) as u64, |addr| addr as u64)
            }
            _ => (-5i64) as u64,
        };
        self.pending = Some(PendingReply::Mapped(result));
    }
    pub fn ready(&mut self, ram: &GuestRam, result: &mut u64) -> bool {
        let Some(expected) = self.pending else {
            return true;
        };
        if self.script_retry().is_some() { return true; }
        if matches!(expected, PendingReply::MapFile { .. }) { return false; }
        if let PendingReply::Mapped(value) = expected {
            self.pending = None;
            *result = value;
            return true;
        }
        let Some(endpoint) = self.rpc_endpoints.socket_endpoint(self.endpoint_index).filter(|_| core::ptr::eq(self.rpc_endpoints, ram.rpc_endpoints())) else {
            self.pending = None;
            *result = (-5i64) as u64;
            return true;
        };
        if self.needs_clock() {
            endpoint
                .socket_control()
                .monotonic_ms
                .fetch_max(now_ms(), core::sync::atomic::Ordering::Relaxed);
        }
        let mut response = [0; 8 + LIMIT];
        let received = endpoint.receive(&mut response);
        self.complete(ram, result, received, &response)
    }

    fn publish(&mut self, args: [u64; 4], packet: &mut [u8], expected: PendingReply) -> Option<bool> {
        for (word, arg) in packet.get_mut(..HEADER)?.chunks_exact_mut(8).zip(args) {
            word.copy_from_slice(&arg.to_le_bytes());
        }
        if !self.rpc_endpoints.socket_endpoint(self.endpoint_index)?.send(packet) { return Some(false); }
        self.pending = Some(expected);
        Some(true)
    }

    fn complete(&mut self, ram: &GuestRam, result: &mut u64, received: ReceiveResult, buffer: &[u8]) -> bool {
        if received == ReceiveResult::Empty {
            return false;
        }
        let Some(expected) = self.pending.take() else {
            return true;
        };
        *result = (-5i64) as u64; // EIO unless the complete reply validates.
        let ReceiveResult::Message(size) = received else {
            return true;
        };
        let Some(bytes) = buffer.get(..size) else {
            return true;
        };
        let Some(ret) = word(bytes, 0).map(|v| v as i64) else {
            return true;
        };
        let data = &bytes[8..];
        if let PendingReply::Script { rip, path, len } = expected {
            if (-4095..0).contains(&ret) && data.is_empty() {
                *result = ret as u64;
            } else if ret == data.len() as i64 && data.len() <= SCRIPT_BYTES {
                let mut header = [0; SCRIPT_BYTES];
                header[..data.len()].copy_from_slice(data);
                self.pending = Some(PendingReply::ScriptReady { rip, path, len, header, size: data.len() });
                *result = SCRIPT_HEADER;
            }
            return true;
        }
        if let PendingReply::Buffer { layout, addr: dst, capacity, next } = expected {
            let marker = ret == FULL_FILE_CHUNK && capacity == LIMIT
                && matches!(next, Some(TransferProgress { offset: None, .. }));
            let ret = if marker { LIMIT as i64 } else { ret };
            if ret < 0 {
                if ret >= -4095 && data.is_empty() {
                    *result = next.filter(|c| c.done != 0).map_or(ret as u64, |c| c.done as u64);
                }
                return true;
            }
            if layout.size(ret as usize, capacity) != Some(data.len()) { return true; }
            let converted;
            let data = if matches!(layout, OutputLayout::Statx) {
                let Ok(record) = data.try_into() else { return true; };
                converted = statx(record);
                &converted[..]
            } else { data };
            if !ram.copy_out(dst, data) {
                return true;
            }
            *result = ret as u64;
            let Some(TransferProgress { fd, offset, total, done }) = next else { return true; };
            let done = done + ret as usize;
            *result = done as u64;
            if (!marker && offset.is_none()) || ret as usize != capacity || done == total { return true; }
            let count = (total - done).min(LIMIT);
            let Some(addr) = dst.checked_add(capacity) else { return true; };
            let read = matches!(layout, OutputLayout::Bytes);
            let (op, pos) = if let Some(start) = offset {
                let Some(pos) = start.checked_add(done as u64).filter(|p| *p <= i64::MAX as u64) else { return true; };
                (if read { PREAD } else { PWRITE }, pos)
            } else {
                (if read { READ } else { WRITE }, CONTINUE_FILE_IO)
            };
            let mut packet = [0; HEADER + LIMIT];
            if !ram.user_range(addr, count, read) { return true; }
            let length = if read { HEADER } else {
                if !ram.read(addr, &mut packet[HEADER..HEADER + count]) { return true; }
                HEADER + count
            };
            let reply = PendingReply::Buffer { layout, addr, capacity: count,
                next: Some(TransferProgress { fd, offset, total, done }) };
            return self.publish([op, fd.0, pos, count as u64], &mut packet[..length], reply) != Some(true);
        }
        let valid = if ret < 0 {
            ret >= -4095 && data.is_empty()
        } else {
            match expected {
                PendingReply::StreamMessage { header, dst, capacity, control } => {
                    let n = ret as usize;
                    if n > capacity || n > data.len() || !ram.user_range(header, 56, true)
                        || !ram.user_range(dst, n, true) { return true; }
                    let Some((used, flags)) = receive_control(ram, control, &data[n..]) else { return true; };
                    ram.write(dst, &data[..n]);
                    ram.write(header + 8, &0u32.to_ne_bytes()); // msg_namelen
                    ram.write(header + 40, &used.to_ne_bytes());
                    ram.write(header + 48, &flags.to_ne_bytes());
                    true
                }
                PendingReply::Buffer { .. } | PendingReply::MapFile { .. } | PendingReply::Mapped(_) | PendingReply::Script { .. } | PendingReply::ScriptReady { .. } => false,
                PendingReply::Address { dst, len, capacity } => {
                    let copied = capacity.min(data.len());
                    if !valid_socket_address(data)
                        || !ram.user_range(len, 4, true)
                        || !ram.user_range(dst, copied, true)
                    {
                        return true;
                    }
                    if copied != 0 {
                        ram.write(dst, &data[..copied]);
                    }
                    ram.write(len, &(data.len() as u32).to_ne_bytes());
                    true
                }
                PendingReply::Select { ptr, requested, bytes } => {
                    let width = bytes.max(SELECT_MIN_BYTES);
                    if data.len() != width * 2 || bytes > FD_SET_BYTES { return true; }
                    let (read, write) = data.split_at(width);
                    let mut count = 0;
                    for (ready, allowed) in [read, write].into_iter().zip(&requested) {
                        for (&bits, &mask) in ready.iter().zip(allowed) {
                            if bits & !mask != 0 { return true; }
                            count += i64::from(bits.count_ones());
                        }
                    }
                    if count != ret || ptr.iter().any(|&p| p != 0 && bytes != 0 && !ram.user_range(p, bytes, true)) {
                        return true;
                    }
                    for (p, set) in ptr.into_iter().zip([read, write, &[0; FD_SET_BYTES]]) {
                        if p != 0 && bytes != 0 { ram.write(p, &set[..bytes]); }
                    }
                    true
                }
                PendingReply::Poll { dst, count, .. } => {
                    if data.len() != count * 2 || !ram.user_range(dst, count * POLLFD_BYTES, true) {
                        return true;
                    }
                    let ready = data
                        .chunks_exact(2)
                        .map(|v| u16::from_ne_bytes([v[0], v[1]]));
                    if ready.clone().any(|v| v & !0x3f != 0)
                        || ready.filter(|v| *v != 0).count() != ret as usize
                    {
                        return true;
                    }
                    for (index, mask) in data.chunks_exact(2).enumerate() {
                        ram.write(dst + index * POLLFD_BYTES + 6, mask);
                    }
                    true
                }
                PendingReply::Connect => ret == 0 && data.is_empty(),
                PendingReply::Scalar => data.is_empty(),
            }
        };
        if valid {
            *result = ret as u64;
        }
        true
    }
    #[cfg(test)]
    pub fn call(&mut self, ram: &GuestRam, gpr: &mut [u64; 15]) -> Option<bool> {
        self.call_for_thread(ram, gpr, 1)
    }
    pub fn call_for_thread(&mut self, ram: &GuestRam, gpr: &mut [u64; 15], threads: u32) -> Option<bool> {
        if !core::ptr::eq(self.rpc_endpoints, ram.rpc_endpoints()) { return None; }
        let Some((_, op, layout)) = syscall_spec(gpr[0]) else {
            gpr[0] = (-38i64) as u64;
            return Some(true);
        };
        let (nr, a, b, c, option) = canonical_call(gpr, op, layout);
        let packages = &self.rpc_endpoints.packages().table(self.file_table)?;
        if let Some(answer) = super::workload_package::syscall(ram, packages, nr, [a, b, c, option, gpr[7], gpr[8]]) {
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
            MAP_TMPFS if super::guest_memory_layout::FILE_PAGES != 0 && a == 0 && b != 0
                && b <= (super::guest_memory_layout::FILE_PAGES * super::guest_memory::PAGE) as u64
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
            MAP_TMPFS if a == 0 && b > LIMIT as u64 && b <= (super::guest_memory_layout::FILE_PAGES * super::guest_memory::PAGE) as u64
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
                let code = super::guest_memory::HAS_JIT_RESERVATION
                    && (super::jit_reservation::BASE..super::jit_reservation::BASE + super::jit_reservation::MAX_RESERVATION).contains(&addr);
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
            OPENAT | MKNODAT | UNLINKAT | NEWFSTATAT | FACCESSAT2 | READLINK | MKDIR | CHMOD | CHOWN | UNLINK | CHDIR => request.marshal_path(ram, gpr, option, threads),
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
            SOCKET | LISTEN | CLOSE | SHUTDOWN | DUP | EVENTFD2 | EPOLL_CREATE1 => None,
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

#[cfg(test)]
mod tests {
    use crate::guest_memory_layout::ProcessGrants;
    use super::*;
    static RAM: GuestRam = GuestRam::new();

    #[test]
    fn script_reply_is_bounded_and_consumed_once() {
        let mut process = SyscallState::new(0);
        let mut path = [0; SCRIPT_BYTES];
        path[..4].copy_from_slice(b"tool");
        let mut packet = [0; 8 + SCRIPT_BYTES + 1];
        packet[8..13].copy_from_slice(b"#!/sh");
        for (ret, size, expected) in [(5i64, 4, -5i64), (257, 257, -5), (-2, 0, -2), (-2, 1, -5), (5, 5, 59)] {
            process.pending = Some(PendingReply::Script { rip: 123, path, len: 4 });
            packet[..8].copy_from_slice(&ret.to_le_bytes());
            let mut result = 0;
            assert!(process.complete(&RAM, &mut result, ReceiveResult::Message(8 + size), &packet));
            assert_eq!(result as i64, expected);
            assert_eq!(process.waiting_endpoint_index(), None);
            assert_eq!(process.script_retry(), (expected == 59).then_some(123));
        }
        assert_eq!(process.take_script(|p, h| {
            assert_eq!(p, b"tool");
            assert_eq!(h, b"#!/sh");
            Ok(3)
        }), Some(Ok(3)));
        assert_eq!(process.script_retry(), None);
    }

    #[test]
    fn guest_cpu_only_advertises_available_v2_instructions() {
        assert_eq!(cpuid(1, u32::MAX)[2], 0x0098_2201);
        assert_eq!(cpuid(1, SSE3)[2], SSE3);
        assert_eq!(cpuid(1, 0)[2], 0);
        assert_eq!(cpuid(0x8000_0001, u32::MAX)[2], LAHF_SAHF);
        assert_eq!(cpuid(0x8000_0001, 0)[2], 0);
        assert_eq!(cpuid(7, u32::MAX), [0; 4]);
    }

    #[test]
    fn cloned_threads_keep_the_process_file_table() {
        for parent_table in 0..super::super::guest_memory_layout::BASE_THREAD_CAPACITY {
            let parent = SyscallState::new(parent_table);
            let fork_call = parent.for_fork(1);
            assert_eq!(fork_call.endpoint_index(), 1);
            assert_eq!(fork_call.for_fork(2).file_table, parent_table);
        }
    }

    #[test]
    fn only_shim_handlers_have_the_local_route() {
        let shim = [14, 39, 40, 63, 96, 100, 102, 104, 107, 108, 110, 115, 117, 118, 119, 120, 126, 157, 186, 201, 218, 228, 229];
        for nr in (0..=1024).chain([1 << 30, 1 << 32, u64::MAX]) {
            assert_eq!(route(nr) == SyscallRoute::Shim, shim.contains(&nr), "syscall {nr}");
        }
    }

    #[test]
    fn only_reviewed_syscalls_can_run_with_peers() {
        let allowed = [0, 1, 7, 13, 20, 44, 45, 143, 145, 204, 233, 281, 291, 309];
        for nr in (0..=1024).chain([1 << 30, 1 << 32, u64::MAX]) {
            assert_eq!(
                route(nr) == SyscallRoute::Concurrent,
                allowed.contains(&nr),
                "syscall {nr}"
            );
        }
    }

    #[test]
    fn stream_clock_follows_the_request_even_after_dup() {
        static RPC_ENDPOINTS: RpcEndpointTable = RpcEndpointTable::new();
        let mut process = SyscallState::with_rpc_endpoints(0, &RPC_ENDPOINTS);
        assert!(!process.needs_clock());
        let reply = PendingReply::buffer(OutputLayout::Bytes, 0, 1);
        assert_eq!(process.publish([READ, 97, 0, 1], &mut [0; HEADER], reply), Some(true));
        assert!(process.needs_clock());
        let mut result = 0;
        assert!(process.complete(&RAM, &mut result, ReceiveResult::Invalid, &[]));
        assert!(!process.needs_clock());
    }

    #[test]
    fn pending_syscall_waits_only_for_an_empty_endpoint_index() {
        let mut process = SyscallState {
            rpc_endpoints: &APPLICATION_ENDPOINTS,
            endpoint_index: 0,
            file_table: 0,
            pending: Some(PendingReply::Scalar),
        };
        let mut result = 17;
        assert!(!process.complete(&RAM, &mut result, ReceiveResult::Empty, &[]));
        assert!(process.pending.is_some());
        assert_eq!(result, 17);
        assert!(process.complete(&RAM, &mut result, ReceiveResult::Invalid, &[]));
        assert!(process.pending.is_none());
        assert_eq!(result as i64, -5);
        assert!(process.ready(&RAM, &mut result));
    }

    #[test]
    fn syscall_reply_must_match_the_pending_operation() {
        let read = PendingReply::buffer(OutputLayout::Bytes, 0, 4);
        let chunk = |offset| PendingReply::Buffer {
            layout: OutputLayout::WriteCount, addr: 0, capacity: LIMIT,
            next: Some(TransferProgress { fd: Fd(16), offset, total: LIMIT * 2, done: LIMIT }),
        };
        for (expected, ret, bytes, want) in [
            (PendingReply::buffer(OutputLayout::Fixed, 0, 4), 1, 4, -5),
            (PendingReply::buffer(OutputLayout::Fixed, 0, 4), 0, 3, -5),
            (PendingReply::buffer(OutputLayout::EpollEvents, 0, 2), 1, 1, -5),
            (PendingReply::buffer(OutputLayout::WriteCount, 0, 2), 1, 1, -5),
            (chunk(None), -9, 0, LIMIT as i64),
            (chunk(None), -9, 1, -5),
            (chunk(None), FULL_FILE_CHUNK, 0, (2 * LIMIT) as i64),
            (chunk(Some(0)), FULL_FILE_CHUNK, 0, -5),
            (PendingReply::buffer(OutputLayout::WriteCount, 0, LIMIT), FULL_FILE_CHUNK, 0, -5),
            (read, 500i64, 0, -5),
            (read, 1, 0, -5),
            (read, 1, 2, -5),
            (read, 5, 5, -5),
            (read, 0, 0, 0),
            (read, -9, 0, -9),
            (read, -9, 1, -5),
            (read, -4096, 0, -5),
            (
                PendingReply::buffer(OutputLayout::Bytes, usize::MAX, 0),
                1,
                0,
                -5,
            ),
            (PendingReply::Scalar, 16, 0, 16),
            (PendingReply::Scalar, 0, 7, -5),
            (PendingReply::Scalar, 1, 8, -5),
            (PendingReply::Scalar, 0, 8, -5), // an open returns only a scalar fd
            (PendingReply::Scalar, 3, 0, 3),
            (PendingReply::Scalar, 1, 1, -5),
            (PendingReply::buffer(OutputLayout::WriteCount, 0, 2), 2, 0, 2),
            (PendingReply::buffer(OutputLayout::WriteCount, 0, 2), 3, 0, -5),
        ] {
            let mut process = SyscallState {
                rpc_endpoints: &APPLICATION_ENDPOINTS,
                endpoint_index: 0,
                file_table: 0,
                pending: Some(expected),
            };
            let mut packet = [0xff; 16];
            packet[..8].copy_from_slice(&ret.to_le_bytes());
            let mut result = 0;
            assert!(process.complete(&RAM, &mut result, ReceiveResult::Message(8 + bytes), &packet));
            assert!(process.pending.is_none());
            assert_eq!(result as i64, want);
        }
    }

    #[test]
    fn select_copies_high_words_and_masks_padding_before_publish() {
        use super::super::guest_memory_layout::{RpcDirection, RpcEndpoint, ComponentKind};
        use super::super::guest_memory::{ExtendedPageTable, LinuxPages, STACK_TOP};
        static RPC_ENDPOINTS: RpcEndpointTable = RpcEndpointTable::new();
        static HIGH: LinuxPages = LinuxPages::new();
        static MAPPED: GuestRam = GuestRam::with_test_bank(&HIGH, super::super::guest_memory::workload::FILES, &RPC_ENDPOINTS);
        ExtendedPageTable::new().init(&MAPPED, ComponentKind::Process(ProcessGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
        let endpoint = RPC_ENDPOINTS.socket_endpoint(0).unwrap();
        let service = RpcEndpoint { outbound: RpcDirection::SocketReturn, own: endpoint.peer, peer: endpoint.own };
        let base = STACK_TOP - 4096;
        let mut process = SyscallState::with_rpc_endpoints(0, &RPC_ENDPOINTS);
        let mut regs = [0; 15];
        regs[0] = SELECT;
        regs[5] = 1025;
        assert_eq!(process.call(&MAPPED, &mut regs), Some(true));
        assert_eq!(regs[0] as i64, -22);
        for (returned, expected) in [(1, 2), (2, -5)] {
            let mut input = [0; 256];
            input[16] = 2; // read fd 129
            input[255] = 0xff; // only write fd 1016 is below nfds
            assert!(MAPPED.write(base, &input));
            regs[0] = 270; // pselect6
            regs[5] = 1017;
            regs[4] = base as u64;
            regs[3] = (base + 128) as u64;
            assert_eq!(process.call(&MAPPED, &mut regs), Some(true));
            let mut request = [0; HEADER + 240];
            assert_eq!(service.receive(&mut request), ReceiveResult::Message(request.len()));
            assert_eq!(word(&request, 0), Some(SELECT));
            assert_eq!(request[HEADER + 8], 2);
            assert_eq!(request[HEADER + 239], 1);
            let mut reply = [0; 8 + 256];
            reply[0] = 2;
            reply[8 + 16] = 2;
            reply[8 + 255] = returned;
            assert!(service.send(&reply));
            let mut result = 0;
            assert!(process.ready(&MAPPED, &mut result));
            assert_eq!(result as i64, expected);
            let mut output = [0; 256];
            assert!(MAPPED.read(base, &mut output));
            if expected == 2 { input[255] = 1; }
            assert_eq!(output, input);
        }
    }

    #[test]
    fn readlink_keeps_the_destination_private_and_bounds_the_reply() {
        use super::super::guest_memory_layout::{RpcDirection, RpcEndpoint, ComponentKind};
        use super::super::guest_memory::{ExtendedPageTable, LinuxPages, STACK_TOP};
        static RPC_ENDPOINTS: RpcEndpointTable = RpcEndpointTable::new();
        static HIGH: LinuxPages = LinuxPages::new();
        static MAPPED: GuestRam = GuestRam::with_test_bank(&HIGH, super::super::guest_memory::workload::FILES, &RPC_ENDPOINTS);
        ExtendedPageTable::new().init(&MAPPED, ComponentKind::Process(ProcessGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
        let endpoint = RPC_ENDPOINTS.socket_endpoint(0).unwrap();
        let service = RpcEndpoint { outbound: RpcDirection::SocketReturn, own: endpoint.peer, peer: endpoint.own };
        let base = STACK_TOP - 4096;
        let mut process = SyscallState::with_rpc_endpoints(0, &RPC_ENDPOINTS);
        let path = b"/proc/self/cwd";
        assert!(MAPPED.write(base, b"/proc/self/cwd\0"));
        let dst = base + 128;
        assert!(MAPPED.write(dst, b"xxxx"));
        let mut regs = [0; 15];
        regs[0] = READLINK;
        regs[5] = base as u64;
        regs[4] = dst as u64;
        regs[3] = 3;
        assert_eq!(process.call(&MAPPED, &mut regs), Some(true));
        let mut packet = [0; HEADER + 14];
        assert_eq!(service.receive(&mut packet), ReceiveResult::Message(packet.len()));
        assert_eq!(word(&packet, 2), Some(0));
        assert_eq!(word(&packet, 3), Some(3));
        assert_eq!(&packet[HEADER..], path);
        assert!(service.send(&[3, 0, 0, 0, 0, 0, 0, 0, b'/', b't', b'm']));
        let mut result = 0;
        assert!(process.ready(&MAPPED, &mut result));
        assert_eq!(result, 3);
        let mut data = [0; 4];
        assert!(MAPPED.read(dst, &mut data));
        assert_eq!(&data, b"/tmx");
    }

    #[test]
    fn io_preserves_send_flags_and_advances_only_acknowledged_bytes() {
        use super::super::guest_memory_layout::{RpcDirection, RpcEndpoint, ComponentKind};
        use super::super::guest_memory::{ExtendedPageTable, LinuxPages, STACK_TOP};
        static RPC_ENDPOINTS: RpcEndpointTable = RpcEndpointTable::new();
        static HIGH: LinuxPages = LinuxPages::new();
        static MAPPED: GuestRam = GuestRam::with_test_bank(&HIGH, super::super::guest_memory::workload::FILES, &RPC_ENDPOINTS);
        ExtendedPageTable::new().init(&MAPPED, ComponentKind::Process(ProcessGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
        let endpoint = RPC_ENDPOINTS.socket_endpoint(0).unwrap();
        let service = RpcEndpoint { outbound: RpcDirection::SocketReturn, own: endpoint.peer, peer: endpoint.own };
        let base = STACK_TOP - 4096;
        let sender = [17u32, 123, 456].map(u32::to_ne_bytes).concat();
        assert_eq!(receive_control(&MAPPED, (base, 32), &[0; 12]), None);
        assert_eq!(receive_control(&MAPPED, (base, 27), &sender), Some((0, 8)));
        assert_eq!(receive_control(&MAPPED, (base, 32), &[0; 4]), None);
        assert_eq!(receive_control(&MAPPED, (base, 32), &[1; 5]), None);
        assert_eq!(receive_control(&MAPPED, (usize::MAX, 32), &sender), None);
        assert_eq!(receive_control(&MAPPED, (base, 32), &sender), Some((32, 0)));
        let mut control = [0; 32];
        assert!(MAPPED.read(base, &mut control));
        assert_eq!(&control[16..28], sender.as_slice());
        assert_eq!(&control[28..], &[0; 4]);
        let mut both = sender.clone();
        both.extend_from_slice(&42i32.to_ne_bytes());
        both.push(1);
        let mut rights = [0; RIGHTS_BYTES];
        assert_eq!(receive_control(&MAPPED, (base, 52), &both), Some((52, 0)));
        assert_eq!(send_rights(&MAPPED, base + 32, 20, &mut rights), Ok(4));
        assert_eq!(rights[..4], 42i32.to_ne_bytes());
        assert_eq!(send_rights(&MAPPED, base, 20, &mut rights), Err(95));
        assert_eq!(send_rights(&MAPPED, usize::MAX, 20, &mut rights), Err(14));
        assert_eq!(receive_control(&MAPPED, (base, 32), &both), Some((32, 8)));
        assert_eq!(receive_control(&MAPPED, (0, 0), &[RIGHTS_TRUNCATED]), Some((0, 8)));
        let fds = [33u32, 16, 24, 17, 34].map(u32::to_ne_bytes).concat();
        let mut batch = fds.clone();
        batch.push(5);
        assert_eq!(receive_control(&MAPPED, (base, 40), &batch), Some((40, 0)));
        assert_eq!(send_rights(&MAPPED, base, 40, &mut rights), Ok(20));
        assert_eq!(&rights[..20], fds.as_slice());
        batch[20] = 5 | RIGHTS_TRUNCATED;
        assert_eq!(receive_control(&MAPPED, (base, 36), &batch), Some((36, 8)));
        batch[20] = 6;
        assert_eq!(receive_control(&MAPPED, (base, 40), &batch), None);
        let data = [0x5au8; LIMIT + 7];
        assert!(MAPPED.write(base, &data));
        for flags in [MSG_DONTWAIT, MSG_DONTWAIT | MSG_NOSIGNAL] {
            let mut process = SyscallState::with_rpc_endpoints(0, &RPC_ENDPOINTS);
            let mut regs = [0; 15];
            regs[0] = SENDTO;
            regs[5] = 32;
            regs[4] = base as u64;
            regs[3] = 78;
            regs[9] = flags;
            assert_eq!(process.call(&MAPPED, &mut regs), Some(true));
            let mut packet = [0; HEADER + 78];
            assert_eq!(service.receive(&mut packet), ReceiveResult::Message(packet.len()));
            assert_eq!(word(&packet, 0), Some(WRITE));
            assert_eq!(word(&packet, 2), Some(flags));
            assert_eq!(&packet[HEADER..], &data[..78]);
            assert!(service.send(&(-11i64).to_le_bytes()));
            let mut result = 0;
            assert!(process.ready(&MAPPED, &mut result));
            assert_eq!(result as i64, -11);
        }
        for (final_reply, expected) in [(7i64, LIMIT + 7), (3, LIMIT + 3), (-28, LIMIT)] {
            let mut process = SyscallState::with_rpc_endpoints(0, &RPC_ENDPOINTS);
            let mut regs = [0; 15];
            regs[0] = PWRITE;
            regs[5] = 16;
            regs[4] = base as u64;
            regs[3] = data.len() as u64;
            regs[9] = 0x12345678;
            assert_eq!(process.call(&MAPPED, &mut regs), Some(true));
            let mut result = 0;
            for (done, count, response) in [(0, LIMIT, LIMIT as i64), (LIMIT, 7, final_reply)] {
                let mut packet = [0; HEADER + LIMIT];
                assert_eq!(service.receive(&mut packet), ReceiveResult::Message(HEADER + count));
                assert_eq!(word(&packet, 2), Some(regs[9] + done as u64));
                assert_eq!(&packet[HEADER..HEADER + count], &data[done..done + count]);
                assert!(service.send(&response.to_le_bytes()));
                assert_eq!(process.ready(&MAPPED, &mut result), done != 0);
            }
            assert_eq!(result, expected as u64);
        }
        for op in [READ, WRITE] {
            for regular in [false, true] {
                let mut process = SyscallState::with_rpc_endpoints(0, &RPC_ENDPOINTS);
                let mut regs = [0; 15];
                regs[0] = op;
                regs[5] = 16;
                regs[4] = base as u64;
                regs[3] = (LIMIT + 7) as u64;
                assert_eq!(process.call(&MAPPED, &mut regs), Some(true));
                let mut result = 0;
                for (part, count) in [LIMIT, 7].into_iter().enumerate() {
                    let mut packet = [0; HEADER + LIMIT];
                    let payload = if op == READ { 0 } else { count };
                    assert_eq!(service.receive(&mut packet), ReceiveResult::Message(HEADER + payload));
                    assert_eq!(word(&packet, 0), Some(op));
                    assert_eq!(word(&packet, 2), Some(if part == 0 { ASK_FILE_CONTINUATION } else { CONTINUE_FILE_IO }));
                    let continuing = regular && part == 0;
                    let ret = if continuing { FULL_FILE_CHUNK } else { count as i64 };
                    let mut reply = [0x5a; 8 + LIMIT];
                    reply[..8].copy_from_slice(&ret.to_le_bytes());
                    assert!(process.waiting_for_service());
                    assert!(service.send(&reply[..8 + if op == READ { count } else { 0 }]));
                    assert!(!process.waiting_for_service());
                    assert_eq!(process.ready(&MAPPED, &mut result), !continuing);
                    if !continuing { break; }
                }
                assert_eq!(result as usize, if regular { LIMIT + 7 } else { LIMIT });
            }
        }
        let mut mapped = SyscallState::with_rpc_endpoints(0, &RPC_ENDPOINTS);
        mapped.pending = Some(PendingReply::Mapped(0));
        assert!(!mapped.waiting_for_service());
        for (ret, bytes, want) in [(7i64, 7, (LIMIT + 7) as i64), (2, 2, (LIMIT + 2) as i64),
            (0, 0, LIMIT as i64), (-5, 0, LIMIT as i64), (7, 6, -5)] {
            let mut process = SyscallState::with_rpc_endpoints(0, &RPC_ENDPOINTS);
            assert!(MAPPED.write(base, &[0; LIMIT + 8]));
            let mut regs = [0; 15];
            regs[0] = PREAD;
            regs[5] = 16;
            regs[4] = base as u64;
            regs[3] = (LIMIT + 7) as u64;
            regs[9] = 4096;
            assert_eq!(process.call(&MAPPED, &mut regs), Some(true));
            let mut result = 0;
            for (done, requested, returned, supplied) in [(0, LIMIT, LIMIT as i64, LIMIT), (LIMIT, 7, ret, bytes)] {
                let mut packet = [0; HEADER];
                assert_eq!(service.receive(&mut packet), ReceiveResult::Message(HEADER));
                assert_eq!(word(&packet, 2), Some(4096 + done as u64));
                assert_eq!(word(&packet, 3), Some(requested as u64));
                let mut reply = [0x5a; 8 + LIMIT];
                reply[..8].copy_from_slice(&returned.to_le_bytes());
                assert!(service.send(&reply[..8 + supplied]));
                assert_eq!(process.ready(&MAPPED, &mut result), done != 0);
            }
            assert_eq!(result as i64, want);
            let mut copied = [0; LIMIT + 8];
            assert!(MAPPED.read(base, &mut copied));
            let written = if want < 0 { LIMIT } else { want as usize };
            assert!(copied[..written].iter().all(|&byte| byte == 0x5a));
            assert!(copied[written..].iter().all(|&byte| byte == 0));
        }
    }

    #[test]
    fn select_reply_accepts_only_requested_high_descriptors_and_exact_count() {
        let wanted = 1u128 << 97;
        for (returned, count, want) in [(wanted, 1i64, 1i64), (wanted << 1, 1, -5), (wanted, 0, -5)] {
            let mut process = SyscallState::new(0);
            let mut requested = [[0; FD_SET_BYTES]; 2];
            requested[0][..16].copy_from_slice(&wanted.to_le_bytes());
            process.pending = Some(PendingReply::Select { ptr: [0; 3], requested, bytes: 16 });
            let mut packet = [0u8; 40];
            packet[..8].copy_from_slice(&count.to_le_bytes());
            packet[8..24].copy_from_slice(&returned.to_le_bytes());
            let mut result = 0;
            assert!(process.complete(&RAM, &mut result, ReceiveResult::Message(packet.len()), &packet));
            assert_eq!(result as i64, want);
        }
    }

    #[test]
    fn sparse_reservation_falls_back_when_the_heap_cannot_fit_a_small_mapping() {
        static RAM: GuestRam = GuestRam::new();
        let mut process = SyscallState::new(0);
        let mut regs = [0; 15];
        let hint = 1u64 << 42;
        regs[5] = hint;
        regs[4] = super::super::guest_memory::PAGE as u64;
        regs[9] = 0x22;
        regs[7] = u64::MAX;
        for (prot, result) in [(3, (-12i64) as u64), (0, hint)] {
            regs[0] = 9;
            regs[3] = prot;
            assert_eq!(process.call(&RAM, &mut regs), Some(true));
            assert_eq!(regs[0], result);
        }
        assert!(RAM.physical(hint as usize).is_none());
        assert_eq!(RAM.change_anonymous(hint as usize, 4096, None), Ok(()));
    }

    #[test]
    fn fragmented_private_buffer_spans_runs_and_returns_all_frames() {
        use super::super::{guest_memory_layout::ComponentKind, guest_memory::{ExtendedPageTable, HeapBudget, LinuxPages, PAGE}};
        static HIGH: LinuxPages = LinuxPages::new();
        static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
        RAM.set_heap_budget(HeapBudget::pages(16).unwrap());
        let mut ept = ExtendedPageTable::new();
        ept.init(&RAM, ComponentKind::Process(ProcessGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
        let top = RAM.map_anonymous(7 * PAGE, 3).unwrap();
        let guard = RAM.map_anonymous(PAGE, 3).unwrap();
        RAM.change_anonymous(top, 7 * PAGE, None).unwrap();
        assert!(RAM.write(guard, b"G"));
        let before = RAM.allocation_stats();
        assert_eq!(&before[2..], &[15 * PAGE, 8 * PAGE]);
        // Three table frames leave exactly twelve data pages.
        assert_eq!(super::anonymous_mapping(&RAM, 0, 13 * PAGE, 3, 0x22), Err(12));
        assert_eq!(RAM.allocation_stats(), before);
        let len = 12 * PAGE;
        let base = super::anonymous_mapping(&RAM, 0, len, 3, 0x22).unwrap();
        assert!(RAM.user_range(base, len, true));
        let mut buf = vec![0; len];
        assert!(RAM.read(base, &mut buf));
        assert!(buf.iter().all(|&b| b == 0));
        buf.fill(42);
        assert!(RAM.write(base, &buf));
        RAM.change_anonymous(base + len - PAGE, PAGE, Some(1)).unwrap();
        assert!(!RAM.write(base, &vec![0; len]));
        buf.fill(0);
        assert!(RAM.read(base, &mut buf));
        assert!(buf.iter().all(|&b| b == 42));
        ept.check_isolation(&RAM, ComponentKind::Process(ProcessGrants::APPLICATION));
        RAM.change_anonymous(base, len, None).unwrap();
        assert_eq!(RAM.allocation_stats(), before);
        assert!(!RAM.user_range(base, 1, false));
        assert!(RAM.read(guard, &mut buf[..1]));
        assert_eq!(buf[0], b'G');
        ept.check_isolation(&RAM, ComponentKind::Process(ProcessGrants::APPLICATION));
    }

    #[test]
    fn large_private_buffer_uses_fragmented_grant_before_demand_paging() {
        use super::super::{guest_memory_layout::ComponentKind, guest_memory::{ExtendedPageTable, HeapBudget, LinuxPages, PAGE}};
        static HIGH: LinuxPages = LinuxPages::new();
        static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
        RAM.set_heap_budget(HeapBudget::pages(801).unwrap());
        let mut ept = ExtendedPageTable::new();
        ept.init(&RAM, ComponentKind::Process(ProcessGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
        let top = RAM.map_anonymous(400 * PAGE, 3).unwrap();
        let guard = RAM.map_anonymous(PAGE, 3).unwrap();
        assert!(RAM.write(guard, b"g"));
        RAM.change_anonymous(top, 400 * PAGE, None).unwrap();
        let before = RAM.allocation_stats();
        assert_eq!(&before[2..], &[800 * PAGE, 400 * PAGE]);
        // Four page-table frames must fit in the same grant.
        assert_eq!(RAM.fragmented_buffer(797 * PAGE), Err(12));
        assert_eq!(RAM.allocation_stats(), before);
        let len = 700 * PAGE;
        let base = super::anonymous_mapping(&RAM, 0, len, 3, 0x22).unwrap();
        assert!(RAM.user_range(base, len, true));
        assert_eq!(RAM.allocation_stats()[2], 96 * PAGE);
        assert!(RAM.write(base + 512 * PAGE - 2, b"data"));
        ept.check_isolation(&RAM, ComponentKind::Process(ProcessGrants::APPLICATION));
        RAM.change_anonymous(base, len, None).unwrap();
        assert_eq!(RAM.allocation_stats(), before);
        let mut byte = [0];
        assert!(RAM.read(guard, &mut byte));
        assert_eq!(byte, *b"g");
    }

    #[test]
    fn fragmented_private_buffer_reuses_small_holes_without_overcommit() {
        use super::super::{guest_memory_layout::ComponentKind, guest_memory::{ExtendedPageTable, HeapBudget, LinuxPages, PAGE}};
        static HIGH: LinuxPages = LinuxPages::new();
        static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
        RAM.set_heap_budget(HeapBudget::pages(192).unwrap());
        let mut ept = ExtendedPageTable::new();
        ept.init(&RAM, ComponentKind::Process(ProcessGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
        // Twelve small holes separated by live pages. Even the largest
        // hole is too small for a single half-megabyte allocation.
        let pool = RAM.map_anonymous(192 * PAGE, 3).unwrap();
        for i in 0..12 {
            RAM.change_anonymous(pool + i * 16 * PAGE, 15 * PAGE, None).unwrap();
        }
        let before = RAM.allocation_stats();
        assert_eq!(&before[2..], &[180 * PAGE, 15 * PAGE]);
        let len = 127 * PAGE;
        for _ in 0..2 {
            let base = super::anonymous_mapping(&RAM, 0, len, 3, 0x22).unwrap();
            assert!(RAM.user_range(base, len, true));
            assert_eq!(RAM.allocation_stats()[2], 50 * PAGE);
            assert_eq!(super::anonymous_mapping(&RAM, 0, len, 3, 0x22), Err(12));
            assert!(RAM.write(base + len - 1, b"x"));
            ept.check_isolation(&RAM, ComponentKind::Process(ProcessGrants::APPLICATION));
            RAM.change_anonymous(base, len, None).unwrap();
            assert_eq!(RAM.allocation_stats(), before);
        }
    }

    #[test]
    fn oversized_private_buffer_uses_the_existing_heap_on_demand() {
        use super::super::{guest_memory_layout::ComponentKind, guest_memory::{ExtendedPageTable, HeapBudget, LinuxPages, PAGE}};
        static HIGH: LinuxPages = LinuxPages::new();
        static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
        RAM.set_heap_budget(HeapBudget::pages(12).unwrap());
        let mut ept = ExtendedPageTable::new();
        ept.init(&RAM, ComponentKind::Process(ProcessGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
        let before = RAM.allocation_stats();
        let len = 300 << 20;
        let base = super::anonymous_mapping(&RAM, 0, len, 3, 0x22).unwrap();
        assert!(RAM.write(base, b"header"));
        let tail = base + len - PAGE;
        assert!(!RAM.sparse_page_fault(tail, 20));
        assert!(!RAM.sparse_page_fault(base + len, 6));
        assert!(RAM.sparse_page_fault(tail, 6));
        let mut data = [1; 4];
        assert!(RAM.read(tail, &mut data));
        assert_eq!(data, [0; 4]);
        assert!(RAM.write(tail, b"tail"));
        RAM.change_anonymous(tail, PAGE, Some(1)).unwrap();
        assert!(!RAM.sparse_page_fault(tail, 7));
        assert!(!RAM.write(tail, b"x"));
        RAM.change_anonymous(base + PAGE, PAGE, Some(0)).unwrap();
        assert!(!RAM.sparse_page_fault(base + PAGE, 6));
        assert!(RAM.sparse_page_fault(base + 2 * PAGE, 4));
        ept.check_isolation(&RAM, ComponentKind::Process(ProcessGrants::APPLICATION));
        RAM.change_anonymous(base, len, None).unwrap();
        assert!(!RAM.sparse_page_fault(tail, 6));
        assert_eq!(RAM.allocation_stats(), before);
        assert_eq!(RAM.reserve_address_space(base, len), Ok(base));
        assert!(!RAM.sparse_page_fault(base, 6));
        ept.check_isolation(&RAM, ComponentKind::Process(ProcessGrants::APPLICATION));
    }

    #[test]
    fn demand_pages_stop_at_the_grant_and_release_on_unmap() {
        use super::super::{guest_memory_layout::ComponentKind, guest_memory::{ExtendedPageTable, HeapBudget, LinuxPages, PAGE}};
        static HIGH: LinuxPages = LinuxPages::new();
        static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
        // Three table pages and one data page leave no room for another fault.
        RAM.set_heap_budget(HeapBudget::pages(4).unwrap());
        let mut ept = ExtendedPageTable::new();
        ept.init(&RAM, ComponentKind::Process(ProcessGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
        let before = RAM.allocation_stats();
        let len = 8 << 20;
        // A sub-threshold buffer still requires physical backing up front.
        assert_eq!(super::anonymous_mapping(&RAM, 0, 1 << 20, 3, 0x22), Err(12));
        assert_eq!(RAM.allocation_stats(), before);
        ept.check_isolation(&RAM, ComponentKind::Process(ProcessGrants::APPLICATION));
        let base = super::anonymous_mapping(&RAM, 0, len, 3, 0x22).unwrap();
        assert!(!RAM.sparse_page_fault(base + PAGE, 6));
        assert!(!RAM.sparse_page_fault(usize::MAX, 4));
        for _ in 0..32 {
            assert_eq!(super::anonymous_mapping(&RAM, 0, len, 3, 0x22), Err(12));
        }
        assert_eq!(RAM.reserve_address_space(base + len, len), Ok(base + len));
        RAM.change_anonymous(base, len, None).unwrap();
        assert_eq!(RAM.allocation_stats(), before);
        assert!(!RAM.sparse_page_fault(base + PAGE, 6));
        ept.check_isolation(&RAM, ComponentKind::Process(ProcessGrants::APPLICATION));
    }

    #[test]
    fn noreserve_defers_backing_even_when_the_range_fits() {
        use super::super::{guest_memory_layout::ComponentKind, guest_memory::{ExtendedPageTable, LinuxPages, PAGE}};
        static HIGH: LinuxPages = LinuxPages::new();
        static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
        let mut ept = ExtendedPageTable::new();
        ept.init(&RAM, ComponentKind::Process(ProcessGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
        let before = RAM.allocation_stats();
        let len = 8 << 20;
        assert!(before[3] >= len);
        let base = super::anonymous_mapping(&RAM, 0, len, 0, 0x4022).unwrap();
        assert_eq!(RAM.allocation_stats(), before);
        assert!(!RAM.user_range(base, PAGE, false));
        RAM.change_anonymous(base + PAGE, PAGE, Some(3)).unwrap();
        assert!(RAM.write(base + PAGE, b"data"));
        assert!(!RAM.user_range(base, PAGE, false));
        assert!(RAM.allocation_stats()[2] < before[2]);
        RAM.change_anonymous(base, len, None).unwrap();
        assert_eq!(RAM.allocation_stats(), before);
    }

    #[test]
    fn sparse_reservation_grants_no_guest_memory() {
        static RAM: GuestRam = GuestRam::new();
        let mut process = SyscallState::new(0);
        let mut regs = [0; 15];
        let hint = 1u64 << 42;
        regs[0] = 9;
        regs[5] = hint;
        regs[4] = 32 << 30;
        regs[9] = 0x22;
        regs[7] = u64::MAX;
        assert_eq!(process.call(&RAM, &mut regs), Some(true));
        assert_eq!(regs[0], hint);
        assert!(!RAM.user_range(hint as usize, 1, false));
        assert!(!RAM.user_range(hint as usize, 1, true));
        assert!(!RAM.executable_address(hint));
        assert!(RAM.physical(hint as usize).is_none());
        regs[0] = 11;
        assert_eq!(process.call(&RAM, &mut regs), Some(true));
        assert_eq!(regs[0], 0);
        assert!(RAM.change_anonymous(hint as usize, 4096, Some(0)).is_err());
    }

    #[test]
    fn path_copy_checks_each_page_and_stops_at_nul() {
        use super::super::{guest_memory_layout::ComponentKind, guest_memory::{ExtendedPageTable, LinuxPages, PAGE}};
        static HIGH: LinuxPages = LinuxPages::new();
        static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
        let mut ept = ExtendedPageTable::new();
        ept.init(&RAM, ComponentKind::Process(ProcessGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
        let base = RAM.map_anonymous(2 * PAGE, 3).unwrap();
        let start = base + PAGE - 2;
        let mut out = [0xaa; 5];
        assert!(RAM.write(start, b"abc\0"));
        assert_eq!(copy_cstr(&RAM, start, &mut out), Ok(4));
        assert_eq!(&out, b"abc\0\xaa");
        assert_eq!(copy_cstr(&RAM, start, &mut out[..3]), Err(36));
        RAM.change_anonymous(base + PAGE, PAGE, None).unwrap();
        assert_eq!(copy_cstr(&RAM, start, &mut out), Err(14));
        assert!(RAM.write(start, b"a\0"));
        assert_eq!(copy_cstr(&RAM, start, &mut out), Ok(2));
        assert_eq!(copy_cstr(&RAM, usize::MAX, &mut out), Err(14));
    }

    use super::super::guest_memory_layout::{RpcDirection, RpcEndpoint};

    #[test]
    fn only_allowlisted_syscall_numbers_reach_ipc_or_local_handlers() {
        use super::super::{
            guest_memory_layout::ComponentKind,
            guest_memory::{ExtendedPageTable, STACK_TOP},
        };
        static HIGH: super::super::guest_memory::LinuxPages = super::super::guest_memory::LinuxPages::new();
        static MAPPED: GuestRam = GuestRam::with_linux_pages(&HIGH);
        ExtendedPageTable::new()
            .init(&MAPPED, ComponentKind::Process(ProcessGrants::APPLICATION), crate::TEST_PROGRAM)
            .unwrap();
        let dst = STACK_TOP - 4096;
        let endpoint = APPLICATION_ENDPOINTS.socket_endpoint(0).unwrap();
        let service = RpcEndpoint {
            outbound: RpcDirection::SocketReturn,
            own: endpoint.peer,
            peer: endpoint.own,
        };
        // Each case uses the same real request/reply pair. Keep one owner
        // so the tests cannot race one another for endpoint zero.
        let cases: &[fn(&GuestRam, &RpcEndpoint<'_>, usize)] = &[
            check_stat_and_mode,
            check_path_updates,
            check_socket_options_and_ioctl,
            check_vector_reads_and_offsets,
            check_gathered_writes,
            check_message_vectors,
            check_limits_and_identity,
            check_file_mapping_replies,
            check_wait_cancellation,
            check_poll_buffers,
            check_poll_masks,
            check_duplicate_flags,
            check_syscall_numbers,
        ];
        for check in cases {
            check(&MAPPED, &service, dst);
        }
    }

    fn check_stat_and_mode(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
        {
            let mut process = SyscallState::new(0);
            let mut regs = [0; 15];
            regs[0] = 332;
            regs[4] = dst as u64;
            regs[3] = 0x1000;
            regs[7] = dst as u64;
            assert!(ram.write(dst, &[0]));
            assert_eq!(process.call(ram, &mut regs), Some(true));
            let mut msg = [0; HEADER];
            assert_eq!(service.receive(&mut msg), ReceiveResult::Message(HEADER));
            assert_eq!((word(&msg, 0), word(&msg, 3)), (Some(NEWFSTATAT), Some(0x1000)));
            let mut reply = [0; 8 + STAT_BYTES];
            reply[56..64].copy_from_slice(&123u64.to_le_bytes());
            assert!(service.send(&reply));
            assert!(process.ready(ram, &mut regs[0]));
            assert_eq!(regs[0], 0);
            let mut record = [0; 256];
            assert!(ram.read(dst, &mut record));
            assert_eq!(word(&record, 5), Some(123));
            assert_eq!(record[255], 0);
        }
        for nr in [90, 268, 452] {
            let mut process = SyscallState::new(0);
            assert!(ram.write(dst, b"leaf\0"));
            let mut regs = [0; 15];
            regs[0] = nr;
            regs[5] = if nr == 90 { dst as u64 } else { 37 };
            regs[4] = if nr == 90 { 0o640 } else { dst as u64 };
            regs[3] = 0o640;
            regs[9] = 0x100;
            assert_eq!(process.call(ram, &mut regs), Some(true));
            let mut msg = [0; HEADER + 4];
            assert_eq!(service.receive(&mut msg), ReceiveResult::Message(msg.len()));
            assert_eq!(word(&msg, 0), Some(CHMOD));
            assert_eq!(word(&msg, 1), Some(if nr == 90 { -100i64 as u64 } else { 37 }));
            assert_eq!(word(&msg, 2), Some(0o640));
            assert_eq!(word(&msg, 3), Some(if nr == 452 { 0x100 } else { 0 }));
            assert_eq!(&msg[HEADER..], b"leaf");
            assert!(service.send(&0i64.to_ne_bytes()));
            assert!(process.ready(ram, &mut regs[0]));
            assert_eq!(regs[0], 0);
        }
    }

    fn check_path_updates(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
        // symlink(2) uses two NUL-terminated strings, like rename(2).
        let mut process = SyscallState::new(0);
        let paths = b"target\0/tmp/link\0";
        assert!(ram.write(dst, paths));
        let mut regs = [0; 15];
        for (nr, dir) in [(SYMLINK, (-100i64) as u64), (266, 17)] {
            regs[0] = nr;
            regs[5] = dst as u64;
            regs[4] = if nr == SYMLINK { (dst + 7) as u64 } else { dir };
            regs[3] = (dst + 7) as u64;
            assert_eq!(process.call(ram, &mut regs), Some(true));
            let mut msg = [0; HEADER + 17];
            assert_eq!(service.receive(&mut msg), ReceiveResult::Message(msg.len()));
            assert_eq!(word(&msg, 0), Some(SYMLINK));
            assert_eq!(word(&msg, 1), Some(dir));
            assert_eq!(&msg[HEADER..], paths);
            assert!(service.send(&0i64.to_le_bytes()));
            assert!(process.ready(ram, &mut regs[0]));
            assert_eq!(regs[0], 0);
        }
        for (nr, now) in [(UTIMENSAT, false), (UTIMENSAT, true), (84, false)] {
            let mut process = SyscallState::new(0);
            let mut regs = [0; 15];
            let path = b"/tmp/copy";
            assert!(ram.write(dst, b"/tmp/copy\0"));
            assert!(ram.write(dst + 32, &[7; 32]));
            regs[0] = nr;
            regs[5] = if nr == 84 { dst as u64 } else { -100i64 as u64 };
            regs[4] = dst as u64;
            regs[3] = if now { 0 } else { (dst + 32) as u64 };
            assert_eq!(process.call(ram, &mut regs), Some(true));
            let mut msg = [0; HEADER + 64];
            let start = HEADER + if nr == UTIMENSAT { 32 } else { 0 };
            assert_eq!(service.receive(&mut msg), ReceiveResult::Message(start + path.len()));
            assert_eq!(&msg[start..start + path.len()], path);
            if nr == UTIMENSAT {
                assert_eq!(word(&msg, 2), Some(1));
                if now {
                    let mut expected = [0; 32];
                    expected[0] = 1;
                    expected[16] = 1;
                    assert_eq!(&msg[HEADER..start], &expected);
                } else {
                    assert_eq!(&msg[HEADER..start], &[7; 32]);
                }
            } else {
                assert_eq!((word(&msg, 0), word(&msg, 3)), (Some(UNLINKAT), Some(0x200)));
            }
            assert!(service.send(&0u64.to_le_bytes()));
            assert!(process.ready(ram, &mut regs[0]));
        }
    }

    fn check_socket_options_and_ioctl(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
        // The service decides which lengths it supports. A misbehaving
        // service still cannot return more than the caller offered.
        for len in [2u32, 4, 8] {
            let mut process = SyscallState::new(0);
            let mut regs = [0; 15];
            regs[0] = GETSOCKOPT;
            regs[9] = dst as u64;
            regs[7] = (dst + 8) as u64;
            assert!(ram.write(dst, &[99; 4]));
            assert!(ram.write(dst + 8, &len.to_ne_bytes()));
            assert_eq!(process.call(ram, &mut regs), Some(true));
            let mut msg = [0; HEADER + 4];
            assert_eq!(service.receive(&mut msg), ReceiveResult::Message(msg.len()));
            assert_eq!(&msg[HEADER..], &len.to_ne_bytes());
            assert!(service.send(&[0; 12]));
            assert!(process.ready(ram, &mut regs[0]));
            assert_eq!(regs[0] as i64, if len < 4 { -5 } else { 0 });
            let mut value = [0; 4];
            assert!(ram.read(dst, &mut value));
            assert_eq!(value, if len < 4 { [99; 4] } else { [0; 4] });
        }
        // An unknown ioctl must not dereference or expose the third argument.
        for command in [FIONBIO, FIOASYNC, u64::MAX] {
            let mut process = SyscallState::new(0);
            let mut regs = [0; 15];
            regs[0] = IOCTL;
            regs[4] = command;
            regs[3] = u64::MAX;
            if command != u64::MAX {
                assert_eq!(process.call(ram, &mut regs), Some(true));
                assert_eq!(regs[0] as i64, -14);
                assert!(process.pending.is_none());
                assert!(ram.write(dst, &42u32.to_ne_bytes()));
                regs[0] = IOCTL;
                regs[3] = dst as u64;
            }
            assert_eq!(process.call(ram, &mut regs), Some(true));
            let mut msg = [0; HEADER];
            assert_eq!(service.receive(&mut msg), ReceiveResult::Message(HEADER));
            assert_eq!(word(&msg, 2), Some(command));
            assert_eq!(word(&msg, 3), Some(if command == u64::MAX { 0 } else { 42 }));
            assert!(service.send(&(-25i64).to_ne_bytes()));
            assert!(process.ready(ram, &mut regs[0]));
            assert_eq!(regs[0] as i64, -25);
        }
    }

    fn check_vector_reads_and_offsets(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
        // musl fread supplies a direct buffer followed by its stdio buffer.
        // A short first vector is a valid stream read. A zero-length leading
        // vector must be skipped without dereferencing its address.
        let vector = dst + 64;
        ram.write(vector, &u64::MAX.to_ne_bytes());
        ram.write(vector + 8, &0u64.to_ne_bytes());
        ram.write(vector + 16, &(dst as u64).to_ne_bytes());
        ram.write(vector + 24, &4u64.to_ne_bytes());
        let mut process = SyscallState::new(0);
        for (address, expected) in [(dst, 100), (0, 100), (usize::MAX - 15, -14)] {
            assert!(ram.write(dst, &[0xab; 32]));
            let clock = crate::tsc_ticks::clock(1).unwrap();
            let result = super::super::shim_local_syscalls::times(address as u64, (clock.0, clock.1 as u32),
                |out, record| ram.copy_out(out as usize, record));
            assert_eq!(result, expected);
            let mut accounting = [0; 32];
            assert!(ram.read(dst, &mut accounting));
            assert_eq!(accounting, if address == dst { [0; 32] } else { [0xab; 32] });
        }
        let mut regs = [0; 15];
        regs[0] = READV;
        regs[4] = vector as u64;
        regs[3] = 2;
        assert_eq!(process.call(ram, &mut regs), Some(true));
        let mut call = [0; HEADER];
        assert_eq!(service.receive(&mut call), ReceiveResult::Message(HEADER));
        assert_eq!((word(&call, 0), word(&call, 3)), (Some(READ), Some(4)));
        let mut reply = [0; 12];
        reply[..8].copy_from_slice(&4u64.to_ne_bytes());
        reply[8..].copy_from_slice(b"test");
        assert!(service.send(&reply));
        assert!(process.ready(ram, &mut regs[0]));
        let mut out = [0; 4];
        ram.read(dst, &mut out);
        assert_eq!(&out, b"test");
        for (nr, offset, op) in [(295, 69, PREAD), (296, 70, PWRITE), (327, 71, PREAD), (328, 72, PWRITE), (327, u64::MAX, READ), (328, u64::MAX, WRITE)] {
            regs[0] = nr;
            regs[9] = offset;
            let mut process = SyscallState::new(0);
            assert_eq!(process.call(ram, &mut regs), Some(true));
            let mut msg = [0; HEADER + 4];
            let write = matches!(nr, 296 | 328);
            assert_eq!(service.receive(&mut msg), ReceiveResult::Message(HEADER + if write { 4 } else { 0 }));
            assert_eq!(word(&msg, 0), Some(op));
            assert_eq!(word(&msg, 2), Some(if offset == u64::MAX { 0 } else { offset }));
            if write { assert_eq!(&msg[HEADER..], b"test"); }
            assert!(service.send(if write { &reply[..8] } else { &reply }));
            assert!(process.ready(ram, &mut regs[0]));
            assert_eq!(regs[0], 4);
        }
        for nr in [295, 296] {
            regs[0] = nr;
            regs[9] = u64::MAX;
            let mut process = SyscallState::new(0);
            assert_eq!(process.call(ram, &mut regs), Some(true));
            assert_eq!(regs[0] as i64, -22);
            assert!(process.pending.is_none());
        }
    }

    fn response_vectors(ram: &GuestRam, dst: usize) -> usize {
        let many = dst + 512;
        for i in 0..32 {
            ram.write(many + i * 16, &(dst as u64).to_ne_bytes());
            ram.write(many + i * 16 + 8, &4u64.to_ne_bytes());
        }
        many
    }

    fn check_gathered_writes(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
        let mut process = SyscallState::new(0);
        let mut regs = [0; 15];
        let mut call = [0; HEADER];
        assert!(ram.write(dst, b"test"));
        // A caller may use one iovec per response header before the body.
        let many = response_vectors(ram, dst);
        regs[0] = WRITEV;
        regs[4] = many as u64;
        regs[3] = 32;
        assert_eq!(process.call(ram, &mut regs), Some(true));
        let mut gathered = [0; HEADER + 128];
        assert_eq!(service.receive(&mut gathered), ReceiveResult::Message(gathered.len()));
        assert_eq!(word(&gathered, 3), Some(128));
        assert!(gathered[HEADER..].chunks_exact(4).all(|bytes| bytes == b"test"));
        assert!(service.send(&128u64.to_ne_bytes()));
        assert!(process.ready(ram, &mut regs[0]));

        let mut regs = [0; 15];
        regs[0] = EPOLL_CREATE;
        regs[5] = 512;
        assert_eq!(process.call(ram, &mut regs), Some(true));
        assert_eq!(service.receive(&mut call), ReceiveResult::Message(HEADER));
        assert_eq!((word(&call, 0), word(&call, 1)), (Some(EPOLL_CREATE1), Some(0)));
        assert!(service.send(&32u64.to_ne_bytes()));
        assert!(process.ready(ram, &mut regs[0]));
        assert_eq!(regs[0], 32);
    }

    fn check_message_vectors(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
        let mut process = SyscallState::new(0);
        let vector = dst + 64;
        assert!(ram.write(dst, b"test"));
        let many = response_vectors(ram, dst);
        // One sendmsg must preserve the record across all nonempty vectors.
        let header = dst + 256;
        ram.write(header, &[0; 56]);
        ram.write(header + 16, &(many as u64).to_ne_bytes());
        ram.write(header + 24, &32u64.to_ne_bytes());
        ram.write(many + 8, &0u64.to_ne_bytes());
        ram.write(many + 16 + 8, &2u64.to_ne_bytes());
        let mut regs = [0; 15];
        regs[0] = SENDMSG;
        regs[4] = header as u64;
        assert_eq!(process.call(ram, &mut regs), Some(true));
        let mut send = [0; HEADER + 122];
        assert_eq!(service.receive(&mut send), ReceiveResult::Message(send.len()));
        assert_eq!(word(&send, 0), Some(SENDMSG));
        assert_eq!(word(&send, 2), Some(0));
        assert_eq!(&send[HEADER..HEADER + 2], b"te");
        assert!(send[HEADER + 2..].chunks_exact(4).all(|part| part == b"test"));
        assert!(service.send(&122u64.to_ne_bytes()));
        assert!(process.ready(ram, &mut regs[0]));
        assert_eq!(regs[0], 122);
        ram.write(header + 24, &1025u64.to_ne_bytes());
        regs[0] = SENDMSG;
        assert_eq!(process.call(ram, &mut regs), Some(true));
        assert_eq!(regs[0] as i64, -90);
        assert_eq!(service.receive(&mut send), ReceiveResult::Empty);
        // A full-size stream write still carries its descriptor exactly once.
        ram.write(header + 16, &(vector as u64).to_ne_bytes());
        let control = dst + 640;
        let body = dst + 1024;
        assert!(ram.write(body, &[0x5a; LIMIT]));
        assert!(ram.write(vector, &(body as u64).to_ne_bytes()));
        assert!(ram.write(vector + 8, &(LIMIT as u64).to_ne_bytes()));
        assert!(ram.write(header + 24, &1u64.to_ne_bytes()));
        assert!(ram.write(header + 32, &(control as u64).to_ne_bytes()));
        assert!(ram.write(header + 40, &20u64.to_ne_bytes()));
        assert!(ram.write(control, &20u64.to_ne_bytes()));
        assert!(ram.write(control + 8, &[1u32, 1, 42].map(u32::to_ne_bytes).concat()));
        regs[0] = SENDMSG;
        assert_eq!(process.call(ram, &mut regs), Some(true));
        let mut batch = [0; HEADER + LIMIT];
        assert_eq!(service.receive(&mut batch), ReceiveResult::Message(batch.len()));
        assert_eq!(word(&batch, 0), Some(SENDMSG));
        assert_eq!(word(&batch, 2), Some(SENDMSG_TRUNCATED));
        assert_eq!(word(&batch, 3), Some((LIMIT - 4) as u64));
        assert_eq!(&batch[HEADER..HEADER + LIMIT - 4], &[0x5a; LIMIT - 4]);
        assert_eq!(&batch[HEADER + LIMIT - 4..], &42u32.to_ne_bytes());
        assert!(service.send(&960u64.to_ne_bytes()));
        assert!(process.ready(ram, &mut regs[0]));
        assert_eq!(regs[0], 960);
    }

    fn check_limits_and_identity(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
        let mut process = SyscallState::new(0);
        // The source and destination can alias. Snapshot the request before
        // sending, and retain the output pointer only in the monitor.
        let limits = [48u8; RLIMIT_BYTES];
        ram.write(dst, &limits);
        let mut regs = [0; 15];
        regs[0] = PRLIMIT64;
        regs[4] = 7;
        regs[3] = dst as u64;
        regs[9] = dst as u64;
        assert_eq!(process.call(ram, &mut regs), Some(true));
        let mut request = [0; HEADER + RLIMIT_BYTES];
        assert_eq!(service.receive(&mut request), ReceiveResult::Message(request.len()));
        assert_eq!(word(&request, 3), Some(1));
        assert_eq!(&request[HEADER..], &limits);
        let mut reply = [0; 8 + RLIMIT_BYTES];
        reply[8..].fill(13);
        assert!(service.send(&reply));
        assert!(process.ready(ram, &mut regs[0]));
        assert_eq!(regs[0], 0);
        let mut old = [0; RLIMIT_BYTES];
        assert!(ram.read(dst, &mut old));
        assert_eq!(old, [13; RLIMIT_BYTES]);
        for nr in [118, 120] {
            use super::super::shim_local_syscalls::{local_call, LocalCall, copy_identity};
            assert_eq!(route(nr), SyscallRoute::Shim);
            assert_eq!(local_call(nr), Some(LocalCall::SavedIdentity));
            let copy = |p: u64, bytes: &[u8]| ram.user_range(p as usize, bytes.len(), true)
                && ram.write(p as usize, bytes);
            let base = dst as u64;
            assert_eq!(copy_identity([base, base + 4, base + 8], copy), 0);
            let mut ids = [0; 12];
            assert!(ram.read(dst, &mut ids));
            assert_eq!(ids.as_slice(), super::super::shim_local_syscalls::USER_ID.to_ne_bytes().repeat(3));
            for bad in 0..3 {
                let mut out = [base; 3];
                out[bad] = u64::MAX;
                let mut calls = 0;
                assert_eq!(copy_identity(out, |p, bytes| { calls += 1; copy(p, bytes) }), -14);
                assert_eq!(calls, bad + 1);
            }
        }
    }

    fn check_file_mapping_replies(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
        let mut process = SyscallState::new(0);
        for result in [-9i64, 2, 3] {
            let mut regs = [0; 15];
            regs[0] = MAP_TMPFS;
            regs[4] = 3;
            regs[3] = 1;
            regs[9] = 2;
            regs[7] = 16;
            assert_eq!(process.call(ram, &mut regs), Some(true));
            let mut msg = [0; HEADER];
            assert_eq!(service.receive(&mut msg), ReceiveResult::Message(HEADER));
            assert_eq!(msg.as_slice(), [PREAD, 16, 0, 3].map(u64::to_le_bytes).concat());
            let mut reply = result.to_le_bytes().to_vec();
            if result >= 0 { reply.extend_from_slice(b"abc"); }
            assert!(service.send(&reply));
            assert!(process.mapping_ready());
            process.finish_mapping(ram);
            assert!(process.ready(ram, &mut regs[0]));
            if result != 3 {
                assert_eq!(regs[0] as i64, if result < 0 { result } else { -5 });
                continue;
            }
            let addr = regs[0] as usize;
            assert!(ram.user_range(addr, 3, false));
            assert!(!ram.user_range(addr, 3, true));
            let mut data = [0; 3];
            assert!(ram.read(addr, &mut data));
            assert_eq!(&data, b"abc");
            ram.change_anonymous(addr, 3, None).unwrap();
        }
    }

    fn check_wait_cancellation(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
        let mut process = SyscallState::new(0);
        // A zero-descriptor poll probes support or waits only for its deadline.
        for nr in [POLL, PPOLL] {
            let mut regs = [0; 15];
            regs[0] = nr;
            regs[5] = u64::MAX; // ignored even when unmapped
            assert_eq!(process.call(ram, &mut regs), Some(true));
            let mut wire = [0; HEADER];
            assert_eq!(service.receive(&mut wire), ReceiveResult::Message(HEADER));
            assert_eq!(word(&wire, 0), Some(POLL));
            assert_eq!(word(&wire, 3), Some(if nr == PPOLL { u64::MAX } else { now_ms() }));
            assert!(service.send(&0i64.to_le_bytes()));
            assert!(process.ready(ram, &mut regs[0]));
            assert_eq!(regs[0], 0);
        }
        // Signals cancel each readiness wait through the same endpoint
        // sequence. Never let cancellation leak into a subsequent request.
        for nr in [SELECT, 270, EPOLL_WAIT, EPOLL_PWAIT] {
            let mut regs = [0; 15];
            regs[0] = nr;
            if matches!(nr, EPOLL_WAIT | EPOLL_PWAIT) {
                regs[5] = 7;
                regs[4] = dst as u64;
                regs[3] = 1;
                regs[9] = u64::MAX;
            }
            assert_eq!(process.call(ram, &mut regs), Some(true));
            let mut wire = [0; HEADER];
            assert_eq!(service.receive(&mut wire), ReceiveResult::Message(HEADER));
            assert!(!service.call_cancelled());
            process.interrupt_wait();
            assert!(service.call_cancelled());
            assert!(service.send(&(-4i64).to_ne_bytes()));
            assert!(process.ready(ram, &mut regs[0]));
            assert_eq!(regs[0] as i64, -4);
        }
    }

    fn check_poll_buffers(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
        let mut process = SyscallState::new(0);
        // A subprocess may poll all three standard streams in one call.
        for count in [3, LIMIT / POLLFD_BYTES, LIMIT / POLLFD_BYTES + 1] {
            let mut regs = [0; 15];
            regs[0] = POLL;
            regs[5] = dst as u64;
            regs[4] = count as u64;
            let bytes = count * POLLFD_BYTES;
            assert!(ram.write(dst, &vec![0xaa; bytes]));
            assert_eq!(process.call(ram, &mut regs), Some(true));
            if bytes > LIMIT {
                assert_eq!(regs[0] as i64, -22);
                assert!(process.pending.is_none());
                continue;
            }
            let mut wire = vec![0; HEADER + bytes];
            assert_eq!(service.receive(&mut wire), ReceiveResult::Message(wire.len()));
            assert!(wire[HEADER..].chunks_exact(8).all(|v| v[..6] == [0xaa; 6] && v[6..] == [0; 2]));
            let mut reply = vec![0; 8 + 2 * count];
            reply[0] = 1;
            reply[8 + 2 * (count - 1)] = 4;
            assert!(service.send(&reply));
            assert!(process.ready(ram, &mut regs[0]));
            assert_eq!(regs[0], 1);
            let mut result = vec![0; bytes];
            assert!(ram.read(dst, &mut result));
            for (index, record) in result.chunks_exact(8).enumerate() {
                assert_eq!(record[..6], [0xaa; 6]);
                assert_eq!(record[6..], [if index + 1 == count { 4 } else { 0 }, 0]);
            }
        }
    }

    fn check_poll_masks(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
        let mut process = SyscallState::new(0);
        let mask_addr = dst + 16;
        assert!(ram.write(mask_addr, &1u64.to_ne_bytes()));
        assert!(ram.write(ram.signal_mask_address(1), &2u64.to_ne_bytes()));
        for (addr, size, errno) in [(mask_addr, 7, 22), (usize::MAX, 8, 14), (mask_addr, 8, 22)] {
            let mut regs = [0; 15];
            regs[0] = PPOLL;
            regs[9] = addr as u64;
            regs[7] = size;
            regs[4] = (LIMIT / POLLFD_BYTES + 1) as u64;
            assert_eq!(process.call_for_thread(ram, &mut regs, 2), Some(true));
            assert_eq!(regs[0] as i64, -errno);
            assert!(process.pending.is_none());
        }
        // A different mask is snapshotted, never installed in the shim.
        for interrupted in [false, true] {
            let mut regs = [0; 15];
            regs[0] = PPOLL;
            regs[5] = dst as u64;
            regs[4] = 1;
            regs[9] = mask_addr as u64;
            regs[7] = 8;
            assert!(ram.write(mask_addr, &1u64.to_ne_bytes()));
            assert_eq!(process.call_for_thread(ram, &mut regs, 2), Some(true));
            assert!(ram.write(mask_addr, &7u64.to_ne_bytes()));
            assert_eq!(process.poll_mask(), Some(1));
            let mut poll = [0; HEADER + POLLFD_BYTES];
            assert_eq!(service.receive(&mut poll), ReceiveResult::Message(poll.len()));
            if interrupted {
                process.interrupt_wait();
                assert!(service.call_cancelled());
                assert!(service.send(&(-4i64).to_ne_bytes()));
            } else {
                assert!(!service.call_cancelled());
                assert!(service.send(&[0; 10]));
            }
            assert!(process.ready(ram, &mut regs[0]));
            assert_eq!(regs[0] as i64, if interrupted { -4 } else { 0 });
            assert_eq!(process.poll_mask(), None);
        }
    }

    fn check_duplicate_flags(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
        let mut process = SyscallState::new(0);
        for (source, target, flags, errno) in [(3, 3, 0, 22), (3, 2, 1, 22)] {
            let mut regs = [0; 15];
            regs[0] = 292;
            regs[5] = source;
            regs[4] = target;
            regs[3] = flags;
            assert_eq!(process.call(ram, &mut regs), Some(true));
            let mut call = [0; HEADER];
            assert_eq!(service.receive(&mut call), ReceiveResult::Message(HEADER));
            assert_eq!(word(&call, 0), Some(DUP2));
            assert_eq!(word(&call, 3), Some(DUP_DISTINCT | flags));
            assert!(service.send(&(-i64::from(errno)).to_ne_bytes()));
            assert!(process.ready(ram, &mut regs[0]));
            assert_eq!(regs[0] as i64, -i64::from(errno));
            assert!(process.pending.is_none());
        }
    }

    fn check_syscall_numbers(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
        assert!(ram.write(dst, &[0; 4]));
        for nr in (0..=1024).chain([0x4000_0000, u64::MAX]) {
            let mut process = SyscallState::new(0);
            let mut regs = syscall_registers(ram, dst, nr);
            let alive = process.call(ram, &mut regs).unwrap();
            let mut wire = [0; HEADER + 32];
            let received = service.receive(&mut wire);
            // Use independent x86-64 ABI numbers as the allowlist oracle.
            match nr {
                0 | 1 | 3 | 7 | 8 | 16 | 17 | 18 | 19 | 20 | 23 | 32 | 33 | 270 | 271 | 41 | 43 | 44 | 45 | 48 | 49 | 50 | 53 | 54 | 232 | 233 | 281 | 72
                | 73 | 74 | 75 | 77 | 79 | 81 | 91 | 93 | 95 | EPOLL_CREATE | 217 | 280 | 285 | 288 | 290 | 291 | 292 | 295 | 296 | 327 | 328 => {
                    assert!(alive && process.pending.is_some());
                    assert_eq!(
                        received,
                        ReceiveResult::Message(HEADER + match nr { 49 => 16, 271 => POLLFD_BYTES, 280 => 32, 285 => 4, _ => 0 })
                    );
                    assert_eq!(
                        word(&wire, 0),
                        Some(match nr {
                            20 | 44 => 1,
                            19 | 45 => 0,
                            295 | 327 => 17,
                            296 | 328 => 18,
                            232 => 281,
                            288 => 43,
                            EPOLL_CREATE => EPOLL_CREATE1,
                            292 => 33,
                            270 => 23,
                            271 => 7,
                            n => n,
                        })
                    );
                    if matches!(nr, 33 | 292) { assert_eq!(word(&wire, 3), Some(if nr == 292 { DUP_DISTINCT | 0x80000 } else { 0 })); }
                    if matches!(nr, 232 | 281) {
                        assert_eq!(word(&wire, 2), Some(0));
                        assert!(service.send(&(-22i64).to_ne_bytes()));
                        assert!(process.ready(ram, &mut regs[0]));
                        assert_eq!(regs[0] as i64, -22);
                    }
                    if nr == 53 {
                        assert_eq!(word(&wire, 1), Some(1));
                        assert_eq!(word(&wire, 2), Some(1));
                        let mut reply = [0; 16];
                        reply[8..12].copy_from_slice(&32i32.to_le_bytes());
                        reply[12..].copy_from_slice(&33i32.to_le_bytes());
                        assert!(service.send(&reply));
                        assert!(process.ready(ram, &mut regs[0]));
                        let mut descriptors = [0; 8];
                        assert!(ram.read(dst, &mut descriptors));
                        assert_eq!(descriptors, reply[8..]);
                    }
                    if nr == 0 {
                        assert!(!process.ready(ram, &mut regs[0]));
                        let mut reply = [0; 10];
                        reply[..8].copy_from_slice(&2u64.to_le_bytes());
                        reply[8..].copy_from_slice(b"ok");
                        assert!(service.send(&reply));
                        assert!(process.ready(ram, &mut regs[0]));
                        assert_eq!(regs[0], 2);
                        let mut bytes = [0; 4];
                        ram.read(dst, &mut bytes);
                        assert_eq!(&bytes, b"ok\0\0");
                    }
                }
                _ => {
                    assert_eq!(received, ReceiveResult::Empty);
                    assert!(process.pending.is_none());
                    match nr {
                        2 | 4 | 5 | 6 | 21 | 22 | 46 | 47 | 51 | 52 | 55 | 80 | 82 | 83 | 84 | 87 | 88 | 89 | 90 | 92 | 94 | 133 | 194 | 195 | 257 | MKNODAT | 262 | 263 | 266 | 268 | 293 | 332 | 439 | 452 => {
                            assert!(alive && regs[0] as i64 == -14)
                        }
                        9 | 10 | 11 | 42 => assert!(alive && regs[0] as i64 == -22),
                        12 => assert!(alive && regs[0] >= (4 << 20)),
                        158 => assert!(alive && regs[0] == 0),
                        100 | 118 | 120 => {
                            assert_eq!(route(nr), SyscallRoute::Shim);
                            assert!(alive && regs[0] as i64 == -38);
                        }
                        318 => assert!(alive && regs[0] == 0),
                        60 | 231 => assert!(!alive),
                        _ => assert!(alive && regs[0] as i64 == -38, "syscall {nr}"),
                    }
                }
            }
        }
    }

    fn syscall_registers(ram: &GuestRam, dst: usize, nr: u64) -> [u64; 15] {
        let mut regs = [0; 15];
        regs[0] = nr;
        if matches!(nr, 33 | 292) { regs[5] = 3; regs[4] = 2; regs[3] = 0x80000; }
        if nr == 271 {
            let mask = 0x85807u64.to_ne_bytes();
            assert!(ram.write(dst + 16, &mask));
            assert!(ram.write(ram.signal_mask_address(0), &mask));
            regs[5] = dst as u64; regs[4] = 1; regs[9] = (dst + 16) as u64; regs[7] = 8;
        }
        if nr == 53 {
            regs[5] = 1; // AF_UNIX
            regs[4] = 1; // SOCK_STREAM
            regs[9] = dst as u64;
        }
        if nr == 280 { regs[3] = dst as u64; }
        if nr == 49 {
            regs[4] = dst as u64;
            regs[3] = 16;
        }
        if nr == 158 {
            regs[5] = 0x1002;
            regs[4] = dst as u64;
        }
        if nr == 0 {
            regs[4] = dst as u64;
            regs[3] = 4;
        }
        regs
    }
}
