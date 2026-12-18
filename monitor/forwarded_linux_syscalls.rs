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

mod service_request;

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
            if self.publish([op, fd.0, pos, count as u64], &mut packet[..length], reply) != Some(true) {
                return true;
            }
            // Continuations publish while consuming a reply, outside syscall dispatch.
            self.rpc_endpoints.service_wait.notify();
            return false;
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
}

#[cfg(test)]
mod syscall_tests;
