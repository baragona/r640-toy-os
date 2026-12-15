#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Each direction has a dedicated 4 KiB page. Its sender writes the payload,
// publication counter and acknowledgment for the reverse direction.
use core::mem::size_of;
use core::sync::atomic::{
    AtomicU16, AtomicU32, AtomicU64, AtomicU8,
    Ordering::{Acquire, Relaxed, Release},
};

#[path = "reply_wait.rs"]
mod reply_wait;
#[path = "lane.rs"]
pub(crate) mod lane;
#[path = "region.rs"]
pub mod region;
#[path = "local_stream.rs"]
pub mod local_stream;
#[path = "stream_read_ahead.rs"]
pub mod stream_read_ahead;

pub const CORE_THREADS: usize = budget(option_env!("LINUX_CORE_THREADS"), 1, THREAD_CONTEXT_LIMIT);
const _: () = assert!(CORE_THREADS == 1 || EXEC_CHILD);
// Prefer space below the grant window. In large images the NIC uses
// its own private pages above the grants, where the service maps its
// separate package index. Neither VM maps the other's backing.
const GRANT_START: usize = 0x1c0000;
pub const DMA_BYTES: usize = 17 * 4096;
const LAST_DMA_BASE: usize = GRANT_START - DMA_BYTES;
// Keep the old private image allowance when DMA fits below grants.
// Larger mailbox banks use the separate driver window and may consume
// eight more pages. The linker checks the actual service image size.
const IMAGE_RESERVE: usize = 0x125000;
const MAILBOX_FLOOR: usize = 0x11d000;
const fn dma_base(end: usize) -> usize {
    if end <= 0x180000 { return 0x180000; }
    if end < 0x1a0000 || CORE_THREADS > 1 { return end.next_multiple_of(0x10000); }
    if end + 4096 > LAST_DMA_BASE {
        assert!(end + 4096 <= GRANT_START);
        return KERNEL_INDEX_BASE;
    }
    LAST_DMA_BASE
}
const fn mailbox_base(bytes: usize) -> usize {
    if CORE_THREADS > 1 {
        // Prefork services reserve the database at 0x1a0000. Grow
        // mailboxes downward from it as the thread budget increases.
        let latest = 0x1a0000 - bytes;
        assert!(latest >= MAILBOX_FLOOR);
        return if latest < 0x160000 { latest } else { 0x160000 };
    }
    let before_dma = 0x180000 - 4096 - bytes;
    if before_dma >= 0x160000 { return 0x160000; }
    if before_dma >= 0x130000 { return before_dma; }
    // Expanded private images leave the usual database area to IPC.
    if bytes > 0x19f000 - 0x130000 {
        let limit = if IMAGE_RESERVE + bytes + 4096 <= LAST_DMA_BASE {
            LAST_DMA_BASE
        } else { GRANT_START };
        let start = limit - 4096 - bytes;
        assert!(start >= MAILBOX_FLOOR);
        return start;
    }
    let start = 0x130000;
    // An aligned end would place the report on the first DMA page.
    if (start + bytes) % 0x10000 == 0 { start - 4096 } else { start }
}
pub const BASE: usize = mailbox_base((MAILBOX_COUNT + REGION_PAGES) * 4096);
// Diagnostic builds use a reserved byte of the request page as a harmless canary.
pub const TEST_WRITE: usize = Direction::Request.address() + core::mem::offset_of!(Page, canary);
pub const THREAD_SLOTS: usize = 4;
pub const PRIVATE_ETHERNET: bool = matches!(option_env!("WORKLOAD_NETWORK"), Some(mode) if matches!(mode.as_bytes(), b"private"));
pub const PEER_THREAD_SLOTS: usize = if PRIVATE_ETHERNET {
    thread_budget(option_env!("PEER_THREADS"))
} else { 0 };
pub const CONTAINER_PROCESS: bool = matches!(option_env!("LINUX_MODE"), Some(mode) if matches!(mode.as_bytes(), b"container"));
pub const PROCESS_TABLES: usize = if CORE_THREADS > 1 { 11 } else if BANK_WORKERS > 1 { THREAD_SLOTS + BANK_WORKERS } else { THREAD_SLOTS + CONTAINER_PROCESS as usize };
// The mailbox ABI reserves the largest table ID for an unbound endpoint.
const _: () = assert!(PROCESS_TABLES <= u8::MAX as usize);
const fn maximum(values: &[usize]) -> usize {
    let mut largest = 0;
    let mut i = 0;
    while i < values.len() {
        if values[i] > largest { largest = values[i]; }
        i += 1;
    }
    largest
}
// The monitor checks this ceiling against the TSS and selector layout.
// Endpoint numbers are independent of the local thread context index.
pub const THREAD_CONTEXT_LIMIT: usize = 61;
pub const MAX_THREAD_CONTEXTS: usize = maximum(&[
    THREAD_SLOTS, PRIMARY_THREADS, PEER_THREAD_SLOTS, SECOND_ENDPOINTS, FOURTH_ENDPOINTS,
    CORE_THREADS, EXEC_THREADS,
    // The bank can grant more helpers than a single process can use.
    if PRIMARY_HELPERS >= THREAD_CONTEXT_LIMIT { THREAD_CONTEXT_LIMIT } else { PRIMARY_HELPERS + 1 },
    // A worker can lease all available helpers in addition to its leader.
    THREAD_POOL_LIMIT + 1,
]);
pub const PRIMARY_THREADS: usize = thread_budget(option_env!("PRIMARY_THREADS"));
const _: () = assert!(PRIMARY_THREADS == THREAD_SLOTS || (CONTAINER_PROCESS
    && PRIMARY_THREADS >= THREAD_SLOTS && CORE_THREADS == 1 && EXEC_THREADS == 1));
pub const fn primary_thread_mailbox(slot: usize) -> usize {
    if CONTAINER_PROCESS && slot >= THREAD_SLOTS { slot + 1 } else { slot }
}
const EXEC_ENDPOINTS: usize = if CONTAINER_PROCESS { PRIMARY_THREADS + 1 } else if EXEC_THREADS > 2 { THREAD_SLOTS + EXEC_THREADS - 1 } else { THREAD_SLOTS };
const WORKER_CAPACITY: usize = u8::MAX as usize - THREAD_SLOTS;
const fn child_budget(value: Option<&str>) -> usize {
    match value {
        Some(s) if matches!(s.as_bytes(), b"0") => 0,
        value => budget(value, 0, WORKER_CAPACITY),
    }
}
pub const PRIMARY_CHILDREN: usize = child_budget(option_env!("PRIMARY_FORK"));
pub const PEER_CHILDREN: usize = child_budget(option_env!("PEER_FORK"));
const SECOND_CHILDREN: usize = child_budget(option_env!("SECOND_STREAM_FORK"));
const FOURTH_CHILDREN: usize = child_budget(option_env!("LOOPBACK_FORK"));
const _: () = assert!(SECOND_CHILDREN == 0 || SECOND_SERVICE && !PAIR_COPY);
const _: () = assert!(FOURTH_CHILDREN == 0 || LOOPBACK_SERVICE);
// Append primary workers so adding them leaves the other banks' VM indices stable.
const SERVICE_WORKERS: usize = PEER_CHILDREN + SECOND_CHILDREN + FOURTH_CHILDREN;
pub const PEER_FORK: bool = SERVICE_WORKERS + PRIMARY_CHILDREN != 0;
pub const fn primary_worker(worker: usize) -> bool {
    PRIMARY_CHILDREN != 0 && worker >= SERVICE_WORKERS && worker < WORKER_VMS
}
// Native kernel page tables end below this page, including the mounted
// storage directory and tail table. Only the library segment maps it.
pub const KERNEL_LIBRARY_BASE: usize = 0xa000;
// Leave room for the service startup frame, nested calls and a guard below the stack.
// Services without a mount share the same image and use the low stack.
pub const SOCKET_STACK_RESERVE: usize = if STACK_SOCKET_BUFFERS { 256 * 1024 } else { 0 };
pub const MIN_KERNEL_STACK_BYTES: usize = 440 * 1024 + SOCKET_STACK_RESERVE;
// With the stack below the entry point, the pages above the grant window
// are free for the service's read-only array of file names and lengths.
pub const KERNEL_INDEX_BASE: usize = 0x1c4000;

// Each record stores a cumulative path end and byte length. Split only
// between files so both read-only ELF segments can be searched directly.
pub type IndexRecord = (u32, u32);
pub const fn index_entries(files: &[(&str, u64)]) -> usize {
    // Large IPC banks displace the temporary block pool or the report
    // above the grant window. Spill index records into the library first.
    let end = if TEST_REPORT >= GRANT_START { TEST_REPORT }
        else if TEMP_BLOCK_BASE >= GRANT_START { TEMP_BLOCK_BASE }
        else { 2usize << 20 };
    let mut remaining = end - KERNEL_INDEX_BASE;
    let mut i = 0;
    while i < files.len() {
        let bytes = core::mem::size_of::<IndexRecord>() + files[i].0.len();
        if bytes > remaining { break; }
        remaining -= bytes;
        i += 1;
    }
    i
}

pub const fn index_path_bytes(files: &[(&str, u64)]) -> usize {
    let mut used = 0;
    let mut i = 0;
    while i < files.len() {
        used += files[i].0.len();
        i += 1;
    }
    used
}

// Mounted services keep inode and descriptor metadata on the stack even
// without fork workers. Decide the layout before per-service mount selection.
const fn mounted(size: Option<&str>) -> bool {
    matches!(size, Some(value) if !value.is_empty())
}
pub const LARGE_KERNEL_STACK: bool = WORKER_VMS != 0
    || mounted(option_env!("WORKLOAD_TMPFS_MIB"))
    || mounted(option_env!("PEER_TMPFS_MIB"))
    || mounted(option_env!("LOOPBACK_TMPFS_MIB"));
// With a mounted tmpfs, reserve a service-only stack before its file blocks.
// The unmapped gap below the grant guards against downward stack growth.
// Large metadata arrays also have temporary copies during service startup.
// The expanded file/path budgets can put the initial frame above 1 MiB.
// Use the same workload options in the linker layout and the monitor.
const EXPANDED_METADATA: bool = budget(option_env!("WORKLOAD_TMPFS_SLOTS"), 192, 256) > 192
    || budget(option_env!("WORKLOAD_TMPFS_PATH_BYTES"), 112, 256) > 112;
// Wide records scale with endpoint count. Keep their backing storage out
// of the fixed low image when the service has a guarded stack grant.
pub const STACK_SOCKET_BUFFERS: bool = LARGE_KERNEL_STACK
    && (SOCKET_PAYLOAD > 1024 || SOCKET_PAYLOAD * SOCKET_ENDPOINTS >= 48 * 1024);
pub const SERVICE_STACK_BYTES: usize = if !LARGE_KERNEL_STACK { 0 }
    else if EXPANDED_METADATA || STACK_SOCKET_BUFFERS { 2 << 20 } else { 1 << 20 };
const _: () = assert!(!PEER_FORK || PRIVATE_ETHERNET && CONTAINER_PROCESS && CORE_THREADS == 1);
pub const WORKER_VMS: usize = if CORE_THREADS > 1 { 8 } else { SERVICE_WORKERS + PRIMARY_CHILDREN };
// The monitor schedules global VM indices. A service sees only the local
// indices in its own bank and can reuse the same layout as another service.
pub const BANK_WORKERS: usize = if PEER_FORK {
    maximum(&[PRIMARY_CHILDREN, PEER_CHILDREN, SECOND_CHILDREN, FOURTH_CHILDREN])
} else { WORKER_VMS };
// Extra thread contexts for forked primary processes follow the dedicated
// primary and exec endpoints. Worker leaders come after every bank's helpers.
pub const PRIMARY_HELPERS: usize = if PRIMARY_CHILDREN == 0 { 0 } else {
    match option_env!("PRIMARY_FORK_THREADS") {
        Some(value) if matches!(value.as_bytes(), b"0") => 0,
        value => budget(value, 0, u8::MAX as usize),
    }
};
pub const PRIMARY_HELPER_BASE: usize = EXEC_ENDPOINTS;
const WORKER_BASE: usize = if PEER_FORK {
    maximum(&[EXEC_ENDPOINTS + PRIMARY_HELPERS, PEER_THREAD_SLOTS,
        if SECOND_CHILDREN > 0 { SECOND_ENDPOINTS } else { 0 },
        if FOURTH_CHILDREN > 0 { FOURTH_ENDPOINTS } else { 0 }])
} else { EXEC_ENDPOINTS + CORE_THREADS - 1 };
pub const fn worker_bank(worker: usize) -> Option<usize> {
    if !PEER_FORK || primary_worker(worker) || worker < PEER_CHILDREN { return None; }
    let mut i = 0;
    let mut end = PEER_CHILDREN;
    while i < BUDGETS.len() {
        end += BUDGETS[i].1;
        if worker < end { return Some(i); }
        i += 1;
    }
    panic!("unassigned worker")
}
pub const fn local_worker(worker: usize) -> usize {
    if primary_worker(worker) { return worker - SERVICE_WORKERS; }
    match worker_bank(worker) {
        Some(i) => worker - PROCESS_SLOTS[i].first_worker,
        None => worker,
    }
}
pub const fn worker_mailbox(local: usize) -> usize { WORKER_BASE + local }
pub const fn worker_table(local: usize) -> usize { if local == 0 { 1 } else if PEER_FORK { THREAD_SLOTS + local } else { local + 3 } }
const fn endpoints(threads: usize, children: usize) -> usize {
    if children == 0 { threads } else { worker_mailbox(children) }
}
// Workers lease helpers from the same pool as the other prefork
// processes. No helper endpoint is tied to a worker's ordinal.
const BASE_ENDPOINTS: usize = worker_mailbox(BANK_WORKERS);
const RESERVED_HELPERS: usize = if PEER_FORK { PEER_THREAD_SLOTS - 1 }
    else if WORKER_VMS == 0 { 0 } else { EXEC_THREADS - 1 + CORE_THREADS - 1 };
const BASE_HELPERS: usize = RESERVED_HELPERS + if CORE_THREADS > 1 { THREAD_SLOTS - 1 } else { 0 };
pub const THREAD_POOL_LIMIT: usize = budget(option_env!("LINUX_THREAD_POOL"), BASE_HELPERS, THREAD_CONTEXT_LIMIT - 1);
const _: () = assert!(THREAD_POOL_LIMIT <= BASE_HELPERS || CORE_THREADS > 1);
const _: () = assert!(MAX_THREAD_CONTEXTS <= THREAD_CONTEXT_LIMIT);
// Execution capacity is independent of the maximum number of live threads.
pub const WORKER_VCPUS: usize = match option_env!("LINUX_WORKER_VCPUS") {
    None => 1,
    Some(n) => match n.as_bytes() { b"" | b"1" => 1, b"2" => 2, _ => panic!("unsupported worker vCPU count") },
};
const _: () = assert!(WORKER_VCPUS == 1 || WORKER_VMS != 0);
pub const PRIMARY_ENDPOINTS: usize = if PEER_FORK { endpoints(EXEC_ENDPOINTS, PRIMARY_CHILDREN) } else { BASE_ENDPOINTS + THREAD_POOL_LIMIT.saturating_sub(RESERVED_HELPERS) };
pub const PEER_ENDPOINTS: usize = endpoints(PEER_THREAD_SLOTS, PEER_CHILDREN);
// Manager and monitor must assign identical handles for any launch plan.
// The original namespaces end at 44. Reserve a device and up to three
// system banks (initial process, exec and fork), then the requested banks.
pub const MAILBOX_BASE: usize = 45;
const BANK_CAPACITY: usize = 3 + ADDITIONAL_PROCESSES + WORKER_VMS + PRIVATE_ETHERNET as usize;
// Scheduling, namespace and unbind operations use the low byte of the
// CPUID leaf. Put those handles first. Reply grants use a 24-bit operand.
pub const WORKER_SCHEDULE: usize = MAILBOX_BASE + PRIMARY_ENDPOINTS + 1 + BANK_CAPACITY;
pub const ADDITIONAL_SCHEDULE: usize = WORKER_SCHEDULE + 2 * WORKER_VMS;
// Each additional process has a service, each with a schedule and namespace.
pub const PEER_MAILBOX_HANDLE: usize = ADDITIONAL_SCHEDULE + 4 * ADDITIONAL_PROCESSES;
pub const EXTRA_REPLIES: usize = PEER_MAILBOX_HANDLE + PEER_ENDPOINTS + ADDITIONAL_ENDPOINTS;
// FIND_MAILBOX returns a 24-bit binding handle. Only schedules and namespaces use the low byte.
const _: () = assert!(PEER_MAILBOX_HANDLE <= 256 && REPLY_END <= 1 << 24);
// The first four replies already have handles 16..20.
pub const REPLY_END: usize = EXTRA_REPLIES + PRIMARY_ENDPOINTS + PEER_ENDPOINTS + ADDITIONAL_ENDPOINTS - 4;
pub const SOCKET_ENDPOINTS: usize = maximum(&[PRIMARY_ENDPOINTS, PEER_ENDPOINTS, endpoints(SECOND_ENDPOINTS, SECOND_CHILDREN), endpoints(FOURTH_ENDPOINTS, FOURTH_CHILDREN)]);
const _: () = assert!(SOCKET_ENDPOINTS <= u8::MAX as usize);
pub const DMA_BASE: usize = dma_base(MAILBOX_END);
pub const TEMP_BLOCK_BASE: usize = if DMA_BASE == KERNEL_INDEX_BASE || TEST_REPORT >= GRANT_START { 0x1e0000 } else if DMA_BASE > 0x180000 { TEST_REPORT + 4096 } else { 0x180000 };
pub const fn core_thread_mailbox(slot: usize) -> usize {
    assert!(slot < CORE_THREADS);
    if slot == 0 { THREAD_SLOTS - 1 } else { EXEC_ENDPOINTS + slot - 1 }
}
// The prefork workload shares helper contexts. Leader endpoints retain their
// process identity for fork, exec and descriptor inheritance.
pub const THREAD_POOL_ENDPOINTS: [usize; THREAD_POOL_LIMIT] = {
    let mut endpoints = [0; THREAD_POOL_LIMIT];
    let mut i = 0;
    while i < THREAD_POOL_LIMIT {
        // Prefer the last reserved helpers for smaller pools, then append
        // extra endpoints beyond the worker leaders.
        let slot = RESERVED_HELPERS.saturating_sub(THREAD_POOL_LIMIT) + i;
        endpoints[i] = if PEER_FORK { i + 1 }
            else if slot >= RESERVED_HELPERS { BASE_ENDPOINTS + slot - RESERVED_HELPERS }
            else if slot < EXEC_THREADS - 1 { exec_thread_mailbox(slot + 1) }
            else { core_thread_mailbox(slot - (EXEC_THREADS - 1) + 1) };
        i += 1;
    }
    endpoints
};
// Each additional destination owns a distinct bank, even when it uses
// the same local thread slots as another process.
pub const SECOND_SERVICE: bool = matches!(option_env!("SECOND_STREAM_IMAGE_FILES"), Some(path) if !path.is_empty());
const fn thread_budget(value: Option<&str>) -> usize {
    budget(value, THREAD_SLOTS, THREAD_CONTEXT_LIMIT)
}
pub const fn budget(value: Option<&str>, default: usize, capacity: usize) -> usize {
    let Some(value) = value else { return default; };
    if value.is_empty() { return default; }
    let mut count = 0;
    let mut i = 0;
    while i < value.len() {
        let byte = value.as_bytes()[i];
        assert!(byte.is_ascii_digit());
        count = count * 10 + (byte - b'0') as usize;
        assert!(count <= capacity, "requested resource exceeds capacity");
        i += 1;
    }
    assert!(count > 0);
    count
}
pub const SECOND_ENDPOINTS: usize = if SECOND_SERVICE {
    thread_budget(option_env!("SECOND_STREAM_THREADS"))
} else { 0 };
pub const PAIR_COPY: bool = matches!(option_env!("PRIVATE_PAIR_COPY"), Some(mode) if matches!(mode.as_bytes(), b"1"));
const _: () = assert!(!PAIR_COPY || SECOND_SERVICE && WORKER_VMS == 0);
pub const LOOPBACK_SERVICE: bool = matches!(option_env!("LOOPBACK_IMAGE_FILES"), Some(path) if !path.is_empty());
const _: () = assert!(!LOOPBACK_SERVICE || SECOND_SERVICE && !PAIR_COPY);
pub const FOURTH_SERVICE: bool = PAIR_COPY || LOOPBACK_SERVICE;
pub const ADDITIONAL_PROCESSES: usize = SECOND_SERVICE as usize + FOURTH_SERVICE as usize;
pub const FOURTH_ENDPOINTS: usize = if LOOPBACK_SERVICE {
    thread_budget(option_env!("LOOPBACK_THREADS"))
} else if PAIR_COPY { THREAD_SLOTS } else { 0 };
// Each process has a leader on its scheduled vCPU. Additional contexts and
// reply slots are packed independently, with no gaps between allocations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessSlots {
    pub mailbox: usize,
    pub threads: usize,
    pub helpers: usize,
    pub first_worker: usize,
    pub workers: usize,
}

impl ProcessSlots {
    pub const fn endpoints(&self) -> usize { endpoints(self.threads, self.workers) }
    pub fn local(&self, mailbox: usize) -> Option<usize> {
        mailbox.checked_sub(self.mailbox).filter(|&slot| slot < self.endpoints())
    }
}

pub const fn process_slots<const N: usize>(base: usize, budgets: &[(usize, usize)]) -> [ProcessSlots; N] {
    assert!(budgets.len() == N);
    let mut slots = [ProcessSlots { mailbox: base, threads: 0, helpers: 0, first_worker: 0, workers: 0 }; N];
    let mut next = base;
    let mut first_worker = PEER_CHILDREN;
    let mut helpers = 0;
    let mut i = 0;
    while i < N {
        let (threads, workers) = budgets[i];
        assert!(threads != 0 && threads <= MAX_THREAD_CONTEXTS && threads <= SOCKET_ENDPOINTS);
        slots[i] = ProcessSlots { mailbox: next, threads, helpers, first_worker, workers };
        helpers += threads - 1;
        first_worker += workers;
        next = match next.checked_add(slots[i].endpoints()) { Some(n) => n, None => panic!("mailbox overflow") };
        i += 1;
    }
    slots
}

pub const SECOND_MAILBOX_BASE: usize = 2 * SOCKET_ENDPOINTS;
const BUDGETS: &[(usize, usize)] = if FOURTH_SERVICE { &[(SECOND_ENDPOINTS, SECOND_CHILDREN), (FOURTH_ENDPOINTS, FOURTH_CHILDREN)] }
    else if SECOND_SERVICE { &[(SECOND_ENDPOINTS, SECOND_CHILDREN)] } else { &[] };
pub const PROCESS_SLOTS: [ProcessSlots; ADDITIONAL_PROCESSES] =
    process_slots(SECOND_MAILBOX_BASE, BUDGETS);
pub const ADDITIONAL_ENDPOINTS: usize = match PROCESS_SLOTS.last() {
    Some(last) => last.mailbox - SECOND_MAILBOX_BASE + last.endpoints(),
    None => 0,
};
const _: () = assert!(!SECOND_SERVICE || PRIVATE_ETHERNET && CONTAINER_PROCESS && WORKER_VCPUS == 1);
pub const MAILBOX_COUNT: usize = 6 + 2 * SOCKET_ENDPOINTS;
pub const fn exec_thread_mailbox(slot: usize) -> usize {
    assert!(slot < EXEC_THREADS);
    if slot == 0 { if CONTAINER_PROCESS { THREAD_SLOTS } else { 2 } } else if EXEC_THREADS == 2 { 1 } else { THREAD_SLOTS + slot - 1 }
}
pub const REPORT_RUNTIME: usize = 360;
pub const REPORT_SCHEDULER: usize = REPORT_RUNTIME + size_of::<u64>();
pub const REPORT_JIT: usize = REPORT_SCHEDULER + 4 * size_of::<u64>();
pub const REPORT_VCPUS: usize = REPORT_JIT + 4 * size_of::<u64>();
pub const REPORT_PROCESS: usize = REPORT_VCPUS + 8;
pub const REPORT_UNSUPPORTED: usize = REPORT_PROCESS + 256;
pub const REPORT_WORKERS: usize = REPORT_UNSUPPORTED + 128;
pub const WORKER_REPORT_SIZE: usize = 32;
pub const REPORT_EXITS: usize = REPORT_WORKERS + WORKER_VMS * WORKER_REPORT_SIZE;
const EXIT_BYTES: usize = 128;
pub const REPORT_WORKER_CALLS: usize = REPORT_EXITS + EXIT_BYTES;
pub const WORKER_CALL_BYTES: usize = 256;
pub const REPORT_ALLOCATION_FAILURES: usize = REPORT_WORKER_CALLS + WORKER_VMS * WORKER_CALL_BYTES;
pub const ALLOCATION_FAILURE_BYTES: usize = 64;
pub const REPORT_CORE_CALLS: usize = REPORT_ALLOCATION_FAILURES + WORKER_VMS * ALLOCATION_FAILURE_BYTES;
pub const CORE_CALL_BYTES: usize = CORE_THREADS * 16;
pub const REPORT_BYTES: usize = REPORT_CORE_CALLS + CORE_CALL_BYTES;
pub const DIAGNOSTIC: bool = matches!(option_env!("LINUX_DIAGNOSTIC"), Some(v) if matches!(v.as_bytes(), b"1"));
const _: () = assert!(!DIAGNOSTIC || REPORT_BYTES <= 4096, "worker diagnostics exceed the report page");
pub const RANDOM_WORD_LEAF: u32 = 0x4000_8400;
pub const RETIRE_LEAF: u32 = 0x4000_8300;
pub const WRITER_RETIRE_HANDLE: u32 = 1;
pub const CONTENTION_READER_SIGNAL: u32 = 2;
// This handle is free in the container-launch profile; the SQLite workload
// uses it independently. Only the manager can install its target.
pub const LISTENER_READY_SIGNAL: u32 = 2;
pub const EXEC_AFTER_LISTEN: bool = matches!(option_env!("CONTAINER_EXEC_AFTER_LISTEN"), Some(s) if matches!(s.as_bytes(), b"1"));
pub const SOCKET_BELL_BASE: u32 = 4;
pub const DOORBELL_LEAF: u32 = 0x40006402;
pub const REGION_PAGES: usize = PRIVATE_ETHERNET as usize
    + (SECOND_SERVICE && !PAIR_COPY) as usize + LOOPBACK_SERVICE as usize;
pub const REGION_BASE: usize = BASE + MAILBOX_COUNT * 4096;
pub const MAILBOX_END: usize = REGION_BASE + REGION_PAGES * 4096;
pub const TEST_REPORT: usize = if CORE_THREADS > 1 { 0x1d0000 } else { MAILBOX_END };
pub const MAC_BYTES: usize = 6;
const ETHERNET_HEADER: usize = 2 * MAC_BYTES + 2;
pub const FRAME_CAPACITY: usize = 2048;
pub const MAX_FRAME: usize = MAC_BYTES + FRAME_CAPACITY;

// Kernel/app wire format: sequence, request-only payload length, then prefix.
pub const TOKEN_BYTES: usize = size_of::<u64>();
pub const PREFIX_START: usize = TOKEN_BYTES + size_of::<u16>();
pub const PREFIX_BYTES: usize = 4;
pub const WEB_LIMIT: usize = 1024;
// A local packet and its credentials, descriptor words and count must fit
// in one reply. The request header is larger and sets the frame ceiling.
const CONTROL_RESERVE: usize = 12 + 4 * RIGHTS_LIMIT + 1;
const MAX_SOCKET_PAYLOAD: usize = FRAME_CAPACITY - 32;
pub const LOCAL_SOCKET_BYTES: usize = budget(option_env!("LOCAL_SOCKET_BYTES"),
    256, MAX_SOCKET_PAYLOAD - CONTROL_RESERVE);
pub const SOCKET_PAYLOAD: usize = maximum(&[1024, (LOCAL_SOCKET_BYTES + CONTROL_RESERVE).next_multiple_of(8)]);
pub const REQUEST_BYTES: usize = PREFIX_START + PREFIX_BYTES;
pub const RESPONSE_BYTES: usize = TOKEN_BYTES + PREFIX_BYTES;
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Manager,
    App,
    Kernel,
    Nic,
    Web,
    Linux,
    Shell,
    ForkChild,
    Worker(usize),
    ExecChild,
    SqlWriter,
    SqlRecovery,
    PeerProcess,
    SecondProcess,
}
// The worker's vfork child uses a separate process table on the worker's mailbox.
pub const SUBPROCESS_TABLE: usize = 2;
pub const PREFORK: bool = matches!(option_env!("LINUX_MODE"), Some(mode) if matches!(mode.as_bytes(), b"python-prefork"));
pub const EXEC_GENERATION: u32 = 1 << 31;
pub const EXEC_CHILD_PATH: &str = match option_env!("LINUX_EXEC_CHILD") { Some(s) => s, None => "" };
pub const WORKER_PROGRAMS: [(&str, u32); 8] = [
    (EXEC_CHILD_PATH, 2), ("/usr/bin/ruby3.3", 3), ("/opt/venv/bin/python3.14", 4),
    ("/bin/sh", 5), ("/usr/bin/id", 6), ("/usr/bin/rm", 7),
    ("/usr/bin/env", 8), ("/usr/bin/chmod", 9),
];
pub const EXEC_CHILD: bool = !EXEC_CHILD_PATH.is_empty();
// All exec threads share one scheduling grant. Larger groups get separate
// kernel request channels after the original four endpoints.
pub const EXEC_THREADS: usize = budget(option_env!("LINUX_EXEC_THREADS"), 1, THREAD_CONTEXT_LIMIT);
const _: () = assert!(EXEC_THREADS == 1 || EXEC_CHILD);
const _: () = assert!(!EXEC_CHILD || PREFORK || CONTAINER_PROCESS);
const _: () = assert!(!CONTAINER_PROCESS || EXEC_CHILD && EXEC_THREADS == 1 && CORE_THREADS == 1);
pub const SQL_CONTENTION: bool = matches!(option_env!("LINUX_MODE"), Some(mode) if matches!(mode.as_bytes(), b"sqlite-contention"));
pub const SQL_RECOVERY_TEST: bool = (SQL_CONTENTION || matches!(option_env!("LINUX_MODE"), Some(mode) if matches!(mode.as_bytes(), b"sqlite-file")))
    && matches!(option_env!("LINUX_EXECUTABLE"), Some(name) if matches!(name.as_bytes(), b"sqlite3"))
    && matches!(option_env!("LINUX_DIAGNOSTIC"), Some(v) if matches!(v.as_bytes(), b"1"));
impl Role {
    pub const fn primary_socket_slot(self) -> Option<usize> {
        match self {
            Self::Worker(worker) => Some(worker_mailbox(local_worker(worker))),
            Self::Linux | Self::SecondProcess | Self::PeerProcess => Some(0),
            Self::Shell | Self::SqlWriter | Self::ForkChild => Some(THREAD_SLOTS - 1),
            Self::SqlRecovery => Some(2),
            Self::ExecChild => Some(exec_thread_mailbox(0)),
            _ => None,
        }
    }
    pub fn accepts_reply(self, mailbox: usize, lane: usize, roles: &[Role]) -> bool {
        match self {
            Self::Linux => lane < primary_socket_capacity(roles) && mailbox == primary_thread_mailbox(lane),
            Self::SecondProcess => lane == 0 && PROCESS_SLOTS.iter().any(|slots| mailbox < slots.threads),
            Self::PeerProcess if PEER_FORK => mailbox == 0,
            Self::PeerProcess => mailbox < PEER_THREAD_SLOTS,
            Self::ExecChild => (0..EXEC_THREADS).any(|i| exec_thread_mailbox(i) == mailbox),
            Self::ForkChild => (0..CORE_THREADS).any(|i| core_thread_mailbox(i) == mailbox),
            Self::Worker(worker) => mailbox == worker_mailbox(local_worker(worker)),
            other => other.primary_socket_slot() == Some(mailbox),
        }
    }
    pub fn linux_abi(self) -> bool {
        matches!(self, Self::Linux | Self::SecondProcess | Self::PeerProcess | Self::Shell | Self::ForkChild | Self::Worker(_) | Self::ExecChild | Self::SqlWriter | Self::SqlRecovery)
    }
}
// Only the dedicated exec mailbox can be skipped in a primary grant.
pub fn primary_socket_capacity(roles: &[Role]) -> usize {
    if EXEC_THREADS == 2 && roles.contains(&Role::ExecChild) { return 1; }
    if PRIMARY_THREADS > THREAD_SLOTS && roles.contains(&Role::ExecChild)
        && roles.iter().filter_map(|role| role.primary_socket_slot()).all(|i| i == 0 || i >= THREAD_SLOTS) {
        return PRIMARY_THREADS;
    }
    roles.iter().filter_map(|role| role.primary_socket_slot())
        .filter(|slot| *slot != 0).min().unwrap_or(THREAD_SLOTS)
}

#[test]
fn private_mailboxes_leave_space_for_report_and_dma() {
    if CORE_THREADS > 1 { return; }
    for endpoints in THREAD_SLOTS..=u64::BITS as usize {
        for controls in 0..=3 {
            let bytes = (6 + 2 * endpoints + controls) * 4096;
            let base = mailbox_base(bytes);
            let end = base + bytes;
            let dma = dma_base(end);
            let floor = 0x128000 - controls.saturating_sub(2) * 4096 - endpoints.saturating_sub(63) * 8192;
            assert!(base >= floor && end + 4096 <= dma);
            assert!(dma + 0x11000 <= 0x1c0000);
            if dma == LAST_DMA_BASE {
                // Once DMA is at its limit, leave every unused page below
                // the mailboxes available for the service image.
                assert_eq!(end + 4096, dma);
            }
        }
    }
}

#[test]
fn expanded_mailboxes_never_cover_grants_or_the_driver_stack() {
    if CORE_THREADS > 1 { return; }
    for controls in 0..=3 {
        let pages = (GRANT_START - MAILBOX_FLOOR) / 4096;
        for endpoints in 65..=(pages - controls - 7) / 2 {
            let bytes = (6 + 2 * endpoints + controls) * 4096;
            let base = mailbox_base(bytes);
            let report = base + bytes;
            assert!(base >= MAILBOX_FLOOR && report + 4096 <= GRANT_START);
            let dma = dma_base(report);
            if IMAGE_RESERVE + bytes + 4096 <= LAST_DMA_BASE {
                assert_eq!(dma, LAST_DMA_BASE);
                assert_eq!(report + 4096, dma);
            } else {
                assert_eq!(dma, KERNEL_INDEX_BASE);
            }
            assert!(dma + DMA_BYTES <= (2 << 20) - 32 * 1024);
        }
    }
}

#[test]
fn primary_socket_grant_stops_at_the_first_sibling_mailbox() {
    assert_eq!(primary_socket_capacity(&[Role::App, Role::Linux]), THREAD_SLOTS);
    assert_eq!(primary_socket_capacity(&[Role::Shell, Role::Linux]), THREAD_SLOTS - 1);
    assert_eq!(primary_socket_capacity(&[Role::SqlWriter, Role::Linux, Role::SqlRecovery]), 2);
}

#[test]
fn exec_thread_mailboxes_fit_the_image_and_do_not_overlap_other_processes() {
    let mut used = [false; SOCKET_ENDPOINTS];
    let main = primary_socket_capacity(&[Role::ExecChild, Role::Linux, Role::ForkChild]);
    used[..main].fill(true);
    used[Role::ForkChild.primary_socket_slot().unwrap()] = true;
    for slot in 0..EXEC_THREADS {
        let mailbox = exec_thread_mailbox(slot);
        assert!(!used[mailbox]);
        used[mailbox] = true;
    }
    for slot in 1..CORE_THREADS {
        let mailbox = core_thread_mailbox(slot);
        assert!(!used[mailbox]);
        used[mailbox] = true;
    }
    let mut tables = [false; PROCESS_TABLES];
    for table in [0, SUBPROCESS_TABLE, THREAD_SLOTS - 1] { tables[table] = true; }
    for worker in 0..BANK_WORKERS {
        assert!(!core::mem::replace(&mut used[worker_mailbox(worker)], true));
        assert!(!core::mem::replace(&mut tables[worker_table(worker)], true));
        assert!(!THREAD_POOL_ENDPOINTS.contains(&worker_mailbox(worker)));
    }
    for worker in 0..WORKER_VMS {
        let slot = worker_mailbox(local_worker(worker));
        for mailbox in 0..SOCKET_ENDPOINTS {
            assert_eq!(Role::Worker(worker).accepts_reply(mailbox, 0, &[]), mailbox == slot);
        }
    }
    for (i, &endpoint) in THREAD_POOL_ENDPOINTS.iter().enumerate() {
        assert!(endpoint < SOCKET_ENDPOINTS);
        assert!(!THREAD_POOL_ENDPOINTS[..i].contains(&endpoint));
    }
    assert!(MAILBOX_END <= DMA_BASE); // DMA region in guest_layout.ld
    // Large peer profiles move the DMA pool with the end of the mailboxes.
    // The prefork layout places the diagnostic page above the complete pool.
    assert!(MAILBOX_END <= TEST_REPORT);
    if CORE_THREADS > 1 {
        assert_eq!(TEST_REPORT, 0x1d0000);
        assert!(DMA_BASE + 0x11000 <= TEST_REPORT);
    } else {
        assert!(TEST_REPORT + 4096 <= DMA_BASE);
    }
}

#[derive(Clone, Copy)]
pub enum Direction {
    Rx,
    Tx,
    Request,
    Response,
    WebRequest,
    WebResponse,
    SocketCall,
    SocketReturn,
}
// Each physical mailbox in a bank occupies one aligned EPT page. A
// monitor-written request is the only direction without a guest writer.
const _: () = {
    assert!(BASE % 4096 == 0 && REGION_BASE == BASE + MAILBOX_COUNT * 4096);
    assert!(core::mem::align_of::<Page>() == 4096);
    let mut assigned = [false; MAILBOX_COUNT];
    let mut i = 0;
    while i < Direction::ALL.len() {
        let d = Direction::ALL[i];
        assert!(d.guest_writer().is_none() == matches!(d, Direction::SocketCall));
        assert!(d.reverse().reverse() as usize == d as usize);
        assert!(d.reverse().pages() == d.pages());
        let mut slot = 0;
        while slot < d.pages() {
            let index = d.index() + slot;
            assert!(!assigned[index]);
            assigned[index] = true;
            slot += 1;
        }
        i += 1;
    }
    let mut page = 0;
    while page < MAILBOX_COUNT {
        assert!(assigned[page]);
        page += 1;
    }
};

impl Direction {
    pub const ALL: [Self; 8] = [
        Self::Rx,
        Self::Tx,
        Self::Request,
        Self::Response,
        Self::WebRequest,
        Self::WebResponse,
        Self::SocketCall,
        Self::SocketReturn,
    ];
    pub const fn address(self) -> usize {
        BASE + self.index() * 4096
    }
    pub const fn index(self) -> usize {
        match self {
            Self::SocketReturn => Self::SocketCall as usize + SOCKET_ENDPOINTS,
            _ => self as usize,
        }
    }
    pub const fn pages(self) -> usize {
        match self {
            Self::SocketCall | Self::SocketReturn => SOCKET_ENDPOINTS,
            _ => 1,
        }
    }
    // Socket requests are copied by the monitor. No guest owns the call page.
    pub const fn guest_writer(self) -> Option<Role> {
        Some(match self {
            Self::Rx => Role::Nic,
            Self::Tx | Self::Request | Self::WebRequest => Role::Kernel,
            Self::Response => Role::App,
            Self::WebResponse => Role::Web,
            Self::SocketCall => return None,
            Self::SocketReturn => Role::Kernel,
        })
    }
    pub const fn reverse(self) -> Self {
        match self {
            Self::Rx => Self::Tx,
            Self::Tx => Self::Rx,
            Self::Request => Self::Response,
            Self::Response => Self::Request,
            Self::WebRequest => Self::WebResponse,
            Self::WebResponse => Self::WebRequest,
            Self::SocketCall => Self::SocketReturn,
            Self::SocketReturn => Self::SocketCall,
        }
    }
    fn permits(self, size: usize) -> bool {
        match self {
            Self::Rx => ((MAC_BYTES + ETHERNET_HEADER)..=MAX_FRAME).contains(&size),
            Self::Tx => (ETHERNET_HEADER..=FRAME_CAPACITY).contains(&size),
            Self::SocketCall => (32..=32 + SOCKET_PAYLOAD).contains(&size),
            Self::SocketReturn => (8..=8 + SOCKET_PAYLOAD).contains(&size),
            Self::Request => size == REQUEST_BYTES,
            Self::Response => size == RESPONSE_BYTES,
            Self::WebRequest | Self::WebResponse => {
                (TOKEN_BYTES + 1..=TOKEN_BYTES + WEB_LIMIT).contains(&size)
            }
        }
    }
}
// Package slots occupy fds 24..32. Each service-owned slot publishes the
// one-based manifest index and 32-bit read cursor together, so recycling a
// descriptor also resets its offset. The monitor checks the manifest on use.
pub const PROC_MAPS_INDEX: usize = u32::MAX as usize - 1;
// Worker command lines reuse the package descriptor cursor. The monitor
// resolves these synthetic indices only within the caller's mailbox bank.
pub const CMDLINE_BASE: usize = 1 << 31;
pub fn command_index(pid: u32) -> Option<usize> {
    let index = CMDLINE_BASE + pid as usize;
    (pid != 0 && index < PROC_MAPS_INDEX).then_some(index)
}
pub const RIGHTS_LIMIT: usize = 8;
pub const PACKAGE_FD: u64 = 24;
pub(crate) const PACKAGE_SLOTS: usize = 8;
// The final handle is reserved for stdin redirected from an image file.
const PACKAGE_HANDLES: usize = PACKAGE_SLOTS + 1;
// Fork copies handles and shares descriptions. Spread both across the
// service's existing reply pages. No extra mappings or writers are needed.
const TABLES_PER_PAGE: usize = PROCESS_TABLES.div_ceil(SOCKET_ENDPOINTS);
const PACKAGE_DESCRIPTIONS: usize = budget(option_env!("PACKAGE_DESCRIPTIONS"),
    PACKAGE_SLOTS * PROCESS_TABLES, PACKAGE_SLOTS * PROCESS_TABLES);
const DESCRIPTIONS_PER_PAGE: usize = PACKAGE_DESCRIPTIONS.div_ceil(SOCKET_ENDPOINTS);
const _: () = assert!(PACKAGE_DESCRIPTIONS >= PACKAGE_SLOTS);
// One atomic slot publishes the one-based description and descriptor flag
// together. Zero is vacant. Only the service mutates flags, the monitor
// copies the whole slot at fork and reads the description for mmap.
const CLOSE_ON_EXEC: u16 = 1 << 15;
const _: () = assert!(PACKAGE_DESCRIPTIONS < CLOSE_ON_EXEC as usize);
fn description(handle: u16) -> Option<usize> {
    (handle & !CLOSE_ON_EXEC).checked_sub(1).map(usize::from)
}

// Each live handle or queued descriptor owns one reference. A service
// queues at most one batch per event object, indexed by its u128 mask.
const _: () = assert!(PACKAGE_HANDLES * PROCESS_TABLES + (u128::BITS as usize + 1) * RIGHTS_LIMIT < u16::MAX as usize);
struct PackageShard {
    handles: [[AtomicU32; PACKAGE_HANDLES]; TABLES_PER_PAGE],
    descriptions: [AtomicU64; DESCRIPTIONS_PER_PAGE],
    references: [AtomicU16; DESCRIPTIONS_PER_PAGE],
}
impl PackageShard {
    const fn new() -> Self {
        Self {
            handles: [const { [const { AtomicU32::new(0) }; PACKAGE_HANDLES] }; TABLES_PER_PAGE],
            descriptions: [const { AtomicU64::new(0) }; DESCRIPTIONS_PER_PAGE],
            references: [const { AtomicU16::new(0) }; DESCRIPTIONS_PER_PAGE],
        }
    }
}

#[derive(Clone, Copy)]
pub struct PackageSlots<'a>(&'a [Page]);

#[derive(Clone, Copy)]
pub struct PackageTable<'a> {
    pool: PackageSlots<'a>,
    handles: &'a [AtomicU32; PACKAGE_HANDLES],
}
impl<'a> PackageSlots<'a> {
    pub fn replies(pages: &'a [Page]) -> Self { Self(pages) }

    #[cfg(test)]
    pub fn test_pages() -> Vec<Page> {
        (0..SOCKET_ENDPOINTS).map(|_| Page::empty()).collect()
    }

    pub fn table(self, process: usize) -> Option<PackageTable<'a>> {
        if process >= PROCESS_TABLES { return None; }
        let page = self.0.get(process / TABLES_PER_PAGE)?;
        Some(PackageTable { pool: self, handles: &page.packages.handles[process % TABLES_PER_PAGE] })
    }

    fn entry(self, index: usize) -> Option<(&'a AtomicU64, &'a AtomicU16)> {
        if index >= PACKAGE_DESCRIPTIONS { return None; }
        let shard = &self.0.get(index / DESCRIPTIONS_PER_PAGE)?.packages;
        let slot = index % DESCRIPTIONS_PER_PAGE;
        Some((&shard.descriptions[slot], &shard.references[slot]))
    }
    /// Called with the single-threaded parent stopped and the child unpublished.
    pub fn inherit(&self, parent: usize, child: usize) -> Option<()> {
        if parent == child { return None; }
        let parent = self.table(parent)?;
        let child = self.table(child)?;
        for (source, target) in parent.handles.iter().zip(child.handles) {
            child.release(target);
            let id = source.load(Acquire);
            if let Some(index) = description(id as u16) {
                self.entry(index)?.1.fetch_add(1, Relaxed);
                target.store(id, Release);
            }
        }
        Some(())
    }
}
impl PackageTable<'_> {
    // A nonzero upper half names a sparse dup target. The fd and the
    // description are sampled together, even during concurrent lookup.
    fn handle(&self, fd: u64) -> Option<(&AtomicU32, u32)> {
        let index = if fd == 0 { PACKAGE_SLOTS } else {
            usize::try_from(fd.checked_sub(PACKAGE_FD)?).ok()?
        };
        if fd == 0 || index < PACKAGE_SLOTS {
            let slot = &self.handles[index];
            let word = slot.load(Acquire);
            return (word >> 16 == 0).then_some((slot, word));
        }
        self.handles[..PACKAGE_SLOTS].iter().find_map(|slot| {
            let word = slot.load(Acquire);
            (u64::from(word >> 16) == fd).then_some((slot, word))
        })
    }
    pub fn descriptor_numbers(&self) -> [u64; PACKAGE_SLOTS] {
        core::array::from_fn(|i| match self.handles[i].load(Acquire) >> 16 {
            0 => PACKAGE_FD + i as u64,
            alias => u64::from(alias),
        })
    }
    pub fn duplicate_high(&self, source: u64, target: u64, cloexec: bool) -> Option<i64> {
        if target < PACKAGE_FD + PACKAGE_SLOTS as u64 || target > u16::MAX as u64 { return None; }
        let id = self.hold_package(source)?;
        let dest = self.handle(target).map(|(slot, _)| slot)
            .or_else(|| self.handles[..PACKAGE_SLOTS].iter().find(|slot| slot.load(Acquire) == 0));
        let Some(dest) = dest else { self.drop_package(id); return Some(-24); };
        let word = ((target as u32) << 16) | u32::from(id | if cloexec { CLOSE_ON_EXEC } else { 0 });
        let old = dest.swap(word, core::sync::atomic::Ordering::AcqRel);
        self.drop_package(old as u16);
        Some(target as i64)
    }
    // The service holds the same description and cursor while SCM_RIGHTS
    // is queued. A receiver gets a fresh descriptor in its own table.
    pub fn hold_package(&self, fd: u64) -> Option<u16> {
        let id = self.handle(fd)?.1 as u16 & !CLOSE_ON_EXEC;
        self.pool.entry(description(id)?)?.1.fetch_add(1, Relaxed);
        Some(id)
    }
    pub fn install_package(&self, id: u16, cloexec: bool) -> Option<u64> {
        let handle = id | if cloexec { CLOSE_ON_EXEC } else { 0 };
        let slot = self.handles[..PACKAGE_SLOTS].iter().position(|s|
            s.compare_exchange(0, u32::from(handle), Release, Relaxed).is_ok())?;
        Some(PACKAGE_FD + slot as u64)
    }
    pub fn drop_package(&self, id: u16) {
        if let Some((_, refs)) = description(id).and_then(|i| self.pool.entry(i)) {
            refs.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
        }
    }
    // Only the serial file service installs or replaces a redirection.
    pub fn redirect_stdin(&self, fd: u64) -> Option<()> {
        let id = self.hold_package(fd)?;
        self.close(0);
        self.handles[PACKAGE_SLOTS].store(u32::from(id), Release);
        Some(())
    }
    pub fn close_all(&self) {
        for handle in self.handles { self.release(handle); }
    }
    fn slot(&self, fd: u64) -> Option<&AtomicU64> {
        Some(self.pool.entry(description(self.handle(fd)?.1 as u16)?)?.0)
    }
    pub fn cloexec(&self, fd: u64) -> Option<bool> {
        let handle = self.handle(fd)?.1 as u16;
        description(handle).map(|_| handle & CLOSE_ON_EXEC != 0)
    }
    pub fn set_cloexec(&self, fd: u64, enabled: bool) -> Option<()> {
        let (slot, old) = self.handle(fd)?;
        description(old as u16)?;
        let new = (old & !u32::from(CLOSE_ON_EXEC)) | if enabled { u32::from(CLOSE_ON_EXEC) } else { 0 };
        slot.compare_exchange(old, new, Release, Relaxed).ok().map(|_| ())
    }
    pub fn open(&self, index: u64, cloexec: bool) -> Option<u64> {
        let tag = u64::from(u32::try_from(index.checked_add(1)?).ok()?) << 32;
        let (id, (record, refs)) = (0..PACKAGE_DESCRIPTIONS).find_map(|id| {
            let entry = self.pool.entry(id)?;
            entry.1.compare_exchange(0, 1, core::sync::atomic::Ordering::AcqRel, Relaxed).ok()?;
            Some((id, entry))
        })?;
        record.store(tag, Release);
        let fd = self.install_package(id as u16 + 1, cloexec);
        if fd.is_none() { refs.store(0, Release); }
        fd
    }
    pub fn close(&self, fd: u64) -> bool {
        let Some((slot, _)) = self.handle(fd) else { return false; };
        self.release(slot)
    }
    fn release(&self, slot: &AtomicU32) -> bool {
        let Some(id) = description(slot.swap(0, core::sync::atomic::Ordering::AcqRel) as u16) else { return false; };
        let Some((_, refs)) = self.pool.entry(id) else { return false; };
        refs.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
        true
    }
    pub fn lookup(&self, fd: u64) -> Option<(usize, u32)> {
        let word = self.slot(fd)?.load(Acquire);
        Some((((word >> 32).checked_sub(1)?) as usize, word as u32))
    }
    pub fn advance(&self, fd: u64, index: usize, pos: u32, count: usize) -> Option<()> {
        let end = pos.checked_add(u32::try_from(count).ok()?)?;
        self.reposition(fd, index, pos, end)
    }
    pub fn reposition(&self, fd: u64, index: usize, pos: u32, end: u32) -> Option<()> {
        let tag = u64::from(u32::try_from(index.checked_add(1)?).ok()?) << 32;
        self.slot(fd)?.compare_exchange(tag | u64::from(pos), tag | u64::from(end),
            core::sync::atomic::Ordering::AcqRel, Relaxed).ok()?;
        Some(())
    }
}

// Guests may observe process state but cannot publish it. EPT enforces
// this even for raw guest stores. Host tests also simulate the monitor.
mod process_state {
    #[cfg(target_os = "none")]
    use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};

    #[repr(transparent)]
    pub struct Published<T>(T);
    impl<T> Published<T> {
        pub(super) const fn new(value: T) -> Self { Self(value) }
    }
    #[cfg(not(target_os = "none"))]
    impl<T> core::ops::Deref for Published<T> {
        type Target = T;
        fn deref(&self) -> &T { &self.0 }
    }
    #[cfg(target_os = "none")]
    impl Published<AtomicU8> {
        pub fn load(&self, order: Ordering) -> u8 { self.0.load(order) }
    }
    #[cfg(target_os = "none")]
    impl Published<AtomicU32> {
        pub fn load(&self, order: Ordering) -> u32 { self.0.load(order) }
    }
}
use process_state::Published;

// File mappings use the first pages of a mounted tmpfs. Only the monitor
// updates reference counts. Spread them over the existing control pages.
// Allow up to 32 MiB per window. The Page layout below and the monitor's
// frame index checks still constrain which budgets can be combined.
const MAX_SHARED_PAGES: usize = (32 << 20) / 4096;
pub const SHARED_PAGES: usize = budget(option_env!("SHARED_MEMORY_PAGES"), 8, MAX_SHARED_PAGES);
// A service can back different windows in multiple processes. Its aggregate
// file pool is bounded by the frame index and control-page space, independently
// of how many pages one process can map at once.
pub const FILE_PAGES: usize = budget(option_env!("SHARED_FILE_PAGES"), 0, u16::MAX as usize);
// Internal MAP_TMPFS mode, distinct from shared permission bits.
pub const PRIVATE_SNAPSHOT: u64 = 1 << 32;
const TAIL_BYTES: usize = if local_stream::TAIL_BYTES < 256 { 256 } else { local_stream::TAIL_BYTES };
const FILE_REFS: usize = FILE_PAGES.div_ceil(SOCKET_ENDPOINTS);
#[repr(C, align(4096))]
pub struct Page {
    published: AtomicU32,
    acknowledged: AtomicU32,
    interrupted: AtomicU64, // valid bit and generation of one interrupted blocking read
    length: AtomicU32,
    payload: [AtomicU8; MAX_FRAME],
    pub canary: AtomicU8,
    pub writer_closed: AtomicU8,
    pub waiting_for_reply: AtomicU8,
    // Only the monitor writes these fields on the socket call page.
    pub file_table: Published<AtomicU8>,
    pub inherited_pid: AtomicU32, // reply page: file descriptors installed by the kernel
    pub worker_program: Published<AtomicU32>, // one-based executable grant, zero before exec
    pub service_generation: Published<AtomicU32>, // primary call page: new supervised prefork process
    pub exited_generation: Published<AtomicU32>, // primary call page: release this process's file table after fork inheritance
    pub fork_generation: Published<AtomicU32>, // published before parent or child returns to userspace
    pub vfork_generation: Published<AtomicU32>, // child borrowing this process address space, including its exec phase
    packages: PackageShard,
    pub fork_parent_table: Published<AtomicU8>,
    stream_flags: AtomicU8,
    extra_streams: [local_stream::RingCursors; local_stream::EXTRA_LANES],
    // Stream pages use the tail for ring overflow. Disjoint worker reply
    // pages use the same storage for a length-prefixed working directory.
    stream_tail: [AtomicU8; TAIL_BYTES],
    pub mapped_files: [AtomicU16; FILE_REFS],
    pub realtime_ms: AtomicU64, // Service wall clock, published on endpoint zero.
    pub monotonic_ms: AtomicU64, // Monitor-written while waiting for readiness or an outbound connection.
}
const _: () = assert!(core::mem::size_of::<Page>() == 4096);
impl Page {
    // The service publishes the worker cwd before acknowledging inheritance
    // or a directory change. Workers run a single thread during exec.
    pub fn publish_exec_cwd(&self, path: &[u8]) {
        let len = u8::try_from(path.len()).unwrap_or(0);
        for (dst, &byte) in self.stream_tail[1..].iter().zip(path) {
            dst.store(byte, Relaxed);
        }
        self.stream_tail[0].store(len, Release);
    }

    pub fn exec_cwd<'a>(&self, out: &'a mut [u8; 255]) -> &'a [u8] {
        let len = usize::from(self.stream_tail[0].load(Acquire));
        for (dst, src) in out[..len].iter_mut().zip(&self.stream_tail[1..]) {
            *dst = src.load(Relaxed);
        }
        &out[..len]
    }

    pub const fn empty() -> Self {
        Self {
            stream_tail: [const { AtomicU8::new(0) }; TAIL_BYTES],
            mapped_files: [const { AtomicU16::new(0) }; FILE_REFS],
            published: AtomicU32::new(0),
            acknowledged: AtomicU32::new(0),
            interrupted: AtomicU64::new(0),
            length: AtomicU32::new(0),
            payload: [const { AtomicU8::new(0) }; MAX_FRAME],
            canary: AtomicU8::new(0),
            writer_closed: AtomicU8::new(0),
            waiting_for_reply: AtomicU8::new(0),
            file_table: Published::new(AtomicU8::new(u8::MAX)),
            inherited_pid: AtomicU32::new(0),
            worker_program: Published::new(AtomicU32::new(0)),
            fork_parent_table: Published::new(AtomicU8::new(0)),
            service_generation: Published::new(AtomicU32::new(0)),
            exited_generation: Published::new(AtomicU32::new(0)),
            fork_generation: Published::new(AtomicU32::new(0)),
            vfork_generation: Published::new(AtomicU32::new(0)),
            packages: PackageShard::new(),
            stream_flags: AtomicU8::new(0),
            extra_streams: [const { local_stream::RingCursors::new() }; local_stream::EXTRA_LANES],
            realtime_ms: AtomicU64::new(0),
            monotonic_ms: AtomicU64::new(0),
        }
    }
}
#[test]
fn worker_reply_replaces_the_entire_working_directory() {
    let page = Page::empty();
    let mut out = [0; 255];
    for path in [b"/first/child".as_slice(), b"/", &[b'x'; 255]] {
        page.publish_exec_cwd(path);
        assert_eq!(page.exec_cwd(&mut out), path);
    }
    page.publish_exec_cwd(&[b'x'; 256]);
    assert!(page.exec_cwd(&mut out).is_empty());
}

#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    Empty,
    Invalid,
    Message(usize),
}

pub struct Endpoint<'a> {
    pub outbound: Direction,
    pub own: &'a Page,
    pub peer: &'a Page,
}
impl<'a> Endpoint<'a> {
    /// The monitor publishes descriptor identity and lifecycle on the call page.
    /// Service EPTs grant read access only. Linux EPTs omit both socket pages.
    pub fn socket_control(&self) -> &'a Page {
        match self.outbound {
            Direction::SocketCall => self.own,
            Direction::SocketReturn => self.peer,
            _ => unreachable!("socket metadata requires a socket endpoint"),
        }
    }

    // Store before sampling publication. The sender publishes before checking
    // the flag, so one side observes the other even across physical sockets.
    pub fn arm_for_reply(&self) -> bool {
        reply_wait::arm(&self.own.waiting_for_reply, || self.unread())
    }
    pub fn peer_armed(&self) -> bool {
        reply_wait::needs_wake(&self.peer.waiting_for_reply)
    }
    fn incoming(&self) -> lane::Consumer<'_> {
        lane::Consumer { bytes: &self.peer.payload, head: &self.peer.published, cursor: &self.own.acknowledged }
    }
    pub fn unread(&self) -> bool { self.incoming().frame_pending() }

    pub fn interrupt_read(&self) {
        self.own.interrupted.store((1u64 << 32) | u64::from(self.own.published.load(Acquire)), Release);
    }
    pub fn cancel_call(&self) {
        self.own.interrupted.store((2u64 << 32) | u64::from(self.own.published.load(Acquire)), Release);
    }
    pub fn call_cancelled(&self) -> bool {
        self.peer.interrupted.load(Acquire) == (2u64 << 32) | u64::from(self.own.acknowledged.load(Relaxed))
    }
    pub fn read_interrupted(&self) -> bool {
        self.peer.interrupted.load(Acquire) == (1u64 << 32) | u64::from(self.own.acknowledged.load(Relaxed))
    }
    pub fn send(&self, bytes: &[u8]) -> bool {
        if !self.outbound.permits(bytes.len()) {
            return false;
        }
        let tx = lane::Producer {
            bytes: &self.own.payload, head: &self.own.published, readers: [&self.peer.acknowledged],
        };
        let sent = tx.write_frame(bytes, &self.own.length, || self.own.interrupted.store(0, Relaxed));
        if !sent { core::hint::spin_loop(); }
        sent
    }
    pub fn receive(&self, dst: &mut [u8]) -> Received {
        let result = self.try_receive(dst);
        if result == Received::Empty {
            core::hint::spin_loop();
        }
        result
    }

    // A dispatcher checking several mailboxes yields once after the pass.
    pub fn try_receive(&self, dst: &mut [u8]) -> Received {
        self.receive_from(dst, self.outbound.reverse())
    }

    // Both endpoints of a private Ethernet pair publish raw transmit frames.
    // Physical NIC receive messages additionally carry the local MAC prefix.
    pub fn receive_ethernet_peer(&self, dst: &mut [u8]) -> Received {
        if !matches!(self.outbound, Direction::Tx) { return Received::Invalid; }
        self.receive_from(dst, Direction::Tx)
    }

    fn receive_from(&self, dst: &mut [u8], source: Direction) -> Received {
        match self.incoming().read_frame(dst, &self.peer.length, |len| source.permits(len)) {
            Ok(None) => Received::Empty,
            Ok(Some(n)) => Received::Message(n),
            Err(_) => Received::Invalid,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn an_early_reply_prevents_parking_and_a_late_reply_requests_a_bell() {
        for early in [true, false] {
            let (call, reply) = (Page::empty(), Page::empty());
            let client = Endpoint { outbound: Direction::SocketCall, own: &call, peer: &reply };
            let kernel = Endpoint { outbound: Direction::SocketReturn, own: &reply, peer: &call };
            if early {
                assert!(kernel.send(&[0;8]));
                assert!(!kernel.peer_armed());
                assert!(!client.arm_for_reply());
                assert!(!kernel.peer_armed());
            } else {
                assert!(client.arm_for_reply());
                assert!(kernel.send(&[0;8]));
                assert!(kernel.peer_armed());
            }
            assert_eq!(client.receive(&mut [0;8]), Received::Message(8));
        }
    }
    #[test]
    fn receiver_bounds_untrusted_lengths_and_handles_counter_wrap() {
        let (own, peer) = (Page::empty(), Page::empty());
        let endpoint = Endpoint {
            outbound: Direction::Request,
            own: &own,
            peer: &peer,
        };
        let mut dst = [9; 12];
        peer.length.store(u32::MAX, Relaxed);
        peer.published.store(1, Release);
        assert_eq!(endpoint.receive(&mut dst), Received::Invalid);
        assert_eq!(dst, [9; 12]);
        assert_eq!(endpoint.receive(&mut dst), Received::Empty);
        peer.length.store(12, Relaxed);
        peer.published.store(u32::MAX, Release);
        assert_eq!(endpoint.receive(&mut dst), Received::Invalid);
        peer.published.store(0, Release);
        assert_eq!(endpoint.receive(&mut dst), Received::Message(12));
        assert_eq!(dst, [0; 12]);
    }
    #[test]
    fn each_direction_enforces_its_wire_size() {
        for (dir, lo, hi) in [
            (Direction::Request, 14, 14),
            (Direction::Response, 12, 12),
            (Direction::Tx, 14, 2048),
            (Direction::Rx, 20, 2054),
            (Direction::SocketCall, 32, 32 + super::SOCKET_PAYLOAD),
            (Direction::SocketReturn, 8, 8 + super::SOCKET_PAYLOAD),
        ] {
            for size in 0..=2055 {
                assert_eq!(dir.permits(size), (lo..=hi).contains(&size));
            }
        }
    }
}

#[test]
fn both_socket_directions_use_the_monitor_published_call_page() {
    let call = Page::empty();
    let reply = Page::empty();
    let client = Endpoint { own: &call, peer: &reply, outbound: Direction::SocketCall };
    let service = Endpoint { own: &reply, peer: &call, outbound: Direction::SocketReturn };
    assert!(core::ptr::eq(client.socket_control(), &call));
    assert!(core::ptr::eq(service.socket_control(), &call));
}


#[test]
fn reply_binding_rejects_another_process_mailbox_in_the_same_bank() {
    let roles = [Role::Linux, Role::Shell];
    assert!(Role::Linux.accepts_reply(0, 0, &roles));
    assert!(!Role::Linux.accepts_reply(1, 0, &roles));
    let shell = Role::Shell.primary_socket_slot().unwrap();
    assert!(!Role::Linux.accepts_reply(shell, shell, &roles));
    assert!(!Role::Shell.accepts_reply(0, 0, &roles));
    assert!(Role::Shell.accepts_reply(shell, 0, &roles));
}

#[test]
fn leased_peer_mailboxes_exclude_all_process_leaders() {
    if !PEER_FORK { return; }
    assert!(THREAD_POOL_ENDPOINTS.iter().copied().eq(1..=THREAD_POOL_LIMIT));
    for leader in core::iter::once(0).chain((0..BANK_WORKERS).map(worker_mailbox)) {
        assert!(!THREAD_POOL_ENDPOINTS.contains(&leader));
    }
    for slot in 1..=THREAD_POOL_LIMIT {
        assert!(slot < PEER_THREAD_SLOTS);
        assert!(!Role::PeerProcess.accepts_reply(slot, 0, &[]));
    }
}

#[test]
fn primary_threads_never_receive_exec_replies() {
    if !CONTAINER_PROCESS { return; }
    let roles = [Role::Linux, Role::ExecChild];
    let mut used = [false; PRIMARY_ENDPOINTS];
    used[exec_thread_mailbox(0)] = true;
    for lane in 0..primary_socket_capacity(&roles) {
        let mailbox = primary_thread_mailbox(lane);
        assert!(!used[mailbox]);
        used[mailbox] = true;
        assert!(Role::Linux.accepts_reply(mailbox, lane, &roles));
        assert!(!Role::Linux.accepts_reply(exec_thread_mailbox(0), lane, &roles));
    }
}

#[test]
fn package_inheritance_across_reply_pages_preserves_one_cursor() {
    let pages = PackageSlots::test_pages();
    let pool = PackageSlots::replies(&pages);
    let parent = pool.table(0).unwrap();
    let last = PROCESS_TABLES - 1;
    assert!(last >= TABLES_PER_PAGE);
    let child = pool.table(last).unwrap();
    let fd = parent.open(17, false).unwrap();
    pool.inherit(0, last).unwrap();
    child.advance(fd, 17, 0, 9).unwrap();
    assert_eq!(parent.lookup(fd), Some((17, 9)));
    assert!(parent.close(fd));
    assert_eq!(child.lookup(fd), Some((17, 9)));
    assert!(child.close(fd));
    assert!(pool.table(PROCESS_TABLES).is_none());
    assert!(pool.entry(PACKAGE_DESCRIPTIONS).is_none());
    assert!(PackageSlots::replies(&pages[..1]).table(last).is_none());
}

#[test]
fn shared_package_budget_reuses_only_released_descriptions() {
    let pages = PackageSlots::test_pages();
    let pool = PackageSlots::replies(&pages);
    for n in 0..PACKAGE_DESCRIPTIONS {
        let table = pool.table(n / PACKAGE_SLOTS).unwrap();
        assert_eq!(table.open(n as u64, false), Some(PACKAGE_FD + (n % PACKAGE_SLOTS) as u64));
    }
    let last = pool.table(PROCESS_TABLES - 1).unwrap();
    assert_eq!(last.open(0, false), None);
    let first = pool.table(0).unwrap();
    assert!(first.close(PACKAGE_FD));
    assert_eq!(first.open(99, false), Some(PACKAGE_FD));
    assert_eq!(first.lookup(PACKAGE_FD), Some((99, 0)));
    assert_eq!(first.lookup(PACKAGE_FD + 1), Some((1, 0)));
}
