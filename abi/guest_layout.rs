// SPDX-License-Identifier: GPL-2.0-only
//! Guest addresses, role assignments and capacity budgets shared with the linker.
use core::mem::size_of;

pub const CORE_THREADS: usize = budget(option_env!("LINUX_CORE_THREADS"), 1, THREAD_CONTEXT_LIMIT);
const _: () = assert!(CORE_THREADS == 1 || EXEC_CHILD);
// Only the service maps socket RPC pages. Its second 2 MiB directory
// slot is free between private low memory and the mounted storage grant.
pub const BASE: usize = 0x160000;
pub const SOCKET_BASE: usize = 0x200000;
pub const DMA_BASE: usize = 0x180000;
pub const DMA_BYTES: usize = 17 * 4096;
// The service and driver use separate private memory at this address.
pub const TEMP_BLOCK_BASE: usize = DMA_BASE;
pub const BASE_THREAD_CAPACITY: usize = 4;
pub const PRIVATE_ETHERNET: bool = matches!(option_env!("WORKLOAD_NETWORK"), Some(mode) if matches!(mode.as_bytes(), b"private"));
pub const PEER_THREAD_CAPACITY: usize = if PRIVATE_ETHERNET {
    thread_budget(option_env!("PEER_THREADS"))
} else { 0 };
pub const CONTAINER_PROCESS: bool = matches!(option_env!("LINUX_MODE"), Some(mode) if matches!(mode.as_bytes(), b"container"));
pub const PROCESS_TABLES: usize = if CORE_THREADS > 1 { 11 } else if MAX_FORK_VMS_PER_BANK > 1 { BASE_THREAD_CAPACITY + MAX_FORK_VMS_PER_BANK } else { BASE_THREAD_CAPACITY + CONTAINER_PROCESS as usize };
// The endpoint ABI reserves the largest table ID for an unbound endpoint.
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
// RpcEndpoint numbers are independent of the local thread context index.
pub const THREAD_CONTEXT_LIMIT: usize = 61;
// The TSS layout limits one process. Helpers in a fork pool can instead
// belong to different processes with independent TSS and thread indices.
const fn process_contexts(threads: usize) -> usize {
    if threads > THREAD_CONTEXT_LIMIT { THREAD_CONTEXT_LIMIT } else { threads }
}

const fn pool_capacity(fork_vms: usize) -> usize {
    1 + (fork_vms + 1) * (THREAD_CONTEXT_LIMIT - 1)
}

const fn pool_budget(value: Option<&str>, fork_vms: usize) -> usize {
    if fork_vms == 0 { return thread_budget(value); }
    budget(value, BASE_THREAD_CAPACITY, pool_capacity(fork_vms))
}

pub const MAX_THREAD_CONTEXTS: usize = maximum(&[
    BASE_THREAD_CAPACITY, APPLICATION_THREADS, PEER_THREAD_CAPACITY,
    process_contexts(UPSTREAM_ENDPOINTS), process_contexts(COMPANION_ENDPOINTS),
    CORE_THREADS, EXEC_THREADS,
    // The bank can grant more helpers than a single process can use.
    process_contexts(APPLICATION_HELPERS + 1),
    // A worker can lease all available helpers in addition to its leader.
    THREAD_POOL_LIMIT + 1,
]);
pub const APPLICATION_THREADS: usize = thread_budget(option_env!("PRIMARY_THREADS"));
const _: () = assert!(APPLICATION_THREADS == BASE_THREAD_CAPACITY || (CONTAINER_PROCESS
    && APPLICATION_THREADS >= BASE_THREAD_CAPACITY && CORE_THREADS == 1 && EXEC_THREADS == 1));
pub const fn application_thread_endpoint_index(thread_index: usize) -> usize {
    if CONTAINER_PROCESS && thread_index >= BASE_THREAD_CAPACITY { thread_index + 1 } else { thread_index }
}
const EXEC_ENDPOINTS: usize = if CONTAINER_PROCESS { APPLICATION_THREADS + 1 } else if EXEC_THREADS > 2 { BASE_THREAD_CAPACITY + EXEC_THREADS - 1 } else { BASE_THREAD_CAPACITY };
const FORK_VM_CAPACITY: usize = u8::MAX as usize - BASE_THREAD_CAPACITY;
const fn child_budget(value: Option<&str>) -> usize {
    match value {
        Some(s) if matches!(s.as_bytes(), b"0") => 0,
        value => budget(value, 0, FORK_VM_CAPACITY),
    }
}
pub const APPLICATION_CHILDREN: usize = child_budget(option_env!("PRIMARY_FORK"));
pub const PEER_CHILDREN: usize = child_budget(option_env!("PEER_FORK"));
const UPSTREAM_CHILDREN: usize = child_budget(option_env!("SECOND_STREAM_FORK"));
const COMPANION_CHILDREN: usize = child_budget(option_env!("LOOPBACK_FORK"));
const _: () = assert!(UPSTREAM_CHILDREN == 0 || UPSTREAM_SERVICE && !PAIR_COPY);
const _: () = assert!(COMPANION_CHILDREN == 0 || LOOPBACK_SERVICE);
// Append primary workers so adding them leaves the other banks' VM indices stable.
const SERVICE_FORK_VMS: usize = PEER_CHILDREN + UPSTREAM_CHILDREN + COMPANION_CHILDREN;
pub const PEER_FORK: bool = SERVICE_FORK_VMS + APPLICATION_CHILDREN != 0;
// Helpers lease independent endpoints when fork VMs share the pool.
// Resolve this once alongside the other image budgets.
const POOLED_IMAGE: ImageGrant = ImageGrant {
    layout_index: None,
    threads: PEER_THREAD_CAPACITY,
    can_exec: CONTAINER_PROCESS,
    replies: if PEER_FORK { 1 } else { PEER_THREAD_CAPACITY },
};

pub const fn is_application_fork_vm(fork_vm: usize) -> bool {
    APPLICATION_CHILDREN != 0 && fork_vm >= SERVICE_FORK_VMS && fork_vm < FORK_VM_COUNT
}
// Native service page tables end below this page, including the mounted
// storage directory and tail table. Only the library segment maps it.
pub const SERVICE_LIBRARY_BASE: usize = 0xb000;
// Leave room for the service startup frame, nested calls and a guard below the stack.
// Services without a mount share the same image and use the low stack.
pub const SOCKET_STACK_RESERVE: usize = if STACK_SOCKET_BUFFERS { 256 * 1024 } else { 0 };
pub const MIN_SERVICE_STACK_BYTES: usize = 440 * 1024 + SOCKET_STACK_RESERVE;
// With the stack below the entry point, the pages above the grant window
// are free for the service's read-only array of file names and lengths.
pub const SERVICE_INDEX_BASE: usize = 0x1c4000;

// Each record stores a cumulative path end and byte length. Split only
// between files so both read-only ELF segments can be searched directly.
pub type IndexRecord = (u32, u32);
pub const fn index_entries(files: &[(&str, u64)]) -> usize {
    let mut remaining = (2usize << 20) - SERVICE_INDEX_BASE;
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
pub const LARGE_SERVICE_STACK: bool = FORK_VM_COUNT != 0
    || mounted(option_env!("WORKLOAD_TMPFS_MIB"))
    || mounted(option_env!("PEER_TMPFS_MIB"))
    || mounted(option_env!("LOOPBACK_TMPFS_MIB"));
const DEFAULT_TMPFS_FILE_COUNT: usize = 192;
pub const fn tmpfs_file_count(value: Option<&str>) -> usize {
    let count = budget(value, DEFAULT_TMPFS_FILE_COUNT, 384);
    assert!(count >= 32);
    count
}

// Each large service has a private stack, followed by any tmpfs blocks.
// The unmapped gap below the grant guards against downward stack growth.
// Large metadata arrays also have temporary copies during service startup.
// The expanded file/path budgets can put the initial frame above 1 MiB.
// Use the same workload options in the linker layout and the monitor.
const EXPANDED_METADATA: bool = tmpfs_file_count(option_env!("WORKLOAD_TMPFS_SLOTS")) > DEFAULT_TMPFS_FILE_COUNT
    || tmpfs_file_count(option_env!("PEER_TMPFS_SLOTS")) > DEFAULT_TMPFS_FILE_COUNT
    || tmpfs_file_count(option_env!("LOOPBACK_TMPFS_SLOTS")) > DEFAULT_TMPFS_FILE_COUNT
    || budget(option_env!("WORKLOAD_TMPFS_PATH_BYTES"), 112, 256) > 112;
// Wide records scale with endpoint count. Keep their backing storage out
// of the fixed low image when the service has a guarded stack grant.
pub const STACK_SOCKET_BUFFERS: bool = LARGE_SERVICE_STACK
    && (SOCKET_PAYLOAD > 1024 || SOCKET_PAYLOAD * SOCKET_ENDPOINTS >= 48 * 1024);
pub const SERVICE_STACK_BYTES: usize = if !LARGE_SERVICE_STACK { 0 }
    else if EXPANDED_METADATA || STACK_SOCKET_BUFFERS { 2 << 20 } else { 1 << 20 };
const _: () = assert!(!PEER_FORK || PRIVATE_ETHERNET && CONTAINER_PROCESS && CORE_THREADS == 1);
pub const FORK_VM_COUNT: usize = if CORE_THREADS > 1 { 8 } else { SERVICE_FORK_VMS + APPLICATION_CHILDREN };
// The monitor schedules global VM indices. A service sees only the local
// indices in its own bank and can reuse the same layout as another service.
pub const MAX_FORK_VMS_PER_BANK: usize = if PEER_FORK {
    maximum(&[APPLICATION_CHILDREN, PEER_CHILDREN, UPSTREAM_CHILDREN, COMPANION_CHILDREN])
} else { FORK_VM_COUNT };
// Extra thread contexts for forked primary processes follow the dedicated
// primary and exec endpoints. Worker leaders come after every bank's helpers.
pub const APPLICATION_HELPERS: usize = if APPLICATION_CHILDREN == 0 { 0 } else {
    match option_env!("PRIMARY_FORK_THREADS") {
        Some(value) if matches!(value.as_bytes(), b"0") => 0,
        value => budget(value, 0, u8::MAX as usize),
    }
};
pub const APPLICATION_HELPER_BASE: usize = EXEC_ENDPOINTS;
const FORK_VM_BASE: usize = if PEER_FORK {
    maximum(&[EXEC_ENDPOINTS + APPLICATION_HELPERS, PEER_THREAD_CAPACITY,
        if UPSTREAM_CHILDREN > 0 { UPSTREAM_ENDPOINTS } else { 0 },
        if COMPANION_CHILDREN > 0 { COMPANION_ENDPOINTS } else { 0 }])
} else { EXEC_ENDPOINTS + CORE_THREADS - 1 };
pub const fn fork_vm_bank(fork_vm: usize) -> Option<usize> {
    if !PEER_FORK || is_application_fork_vm(fork_vm) || fork_vm < PEER_CHILDREN { return None; }
    let mut i = 0;
    let mut end = PEER_CHILDREN;
    while i < BUDGETS.len() {
        end += BUDGETS[i].1;
        if fork_vm < end { return Some(i); }
        i += 1;
    }
    panic!("unassigned worker")
}
pub const fn local_fork_vm(fork_vm: usize) -> usize {
    if is_application_fork_vm(fork_vm) { return fork_vm - SERVICE_FORK_VMS; }
    match fork_vm_bank(fork_vm) {
        Some(i) => fork_vm - PROCESS_LAYOUTS[i].first_fork_vm,
        None => fork_vm,
    }
}
pub const fn fork_vm_endpoint_index(local: usize) -> usize { FORK_VM_BASE + local }
pub const fn fork_vm_table(local: usize) -> usize { if local == 0 { 1 } else if PEER_FORK { BASE_THREAD_CAPACITY + local } else { local + 3 } }
const fn endpoints(threads: usize, children: usize) -> usize {
    if children == 0 { threads } else { fork_vm_endpoint_index(children) }
}
// Workers lease helpers from the same pool as the other prefork
// processes. No helper endpoint is tied to a worker's ordinal.
const BASE_ENDPOINTS: usize = fork_vm_endpoint_index(MAX_FORK_VMS_PER_BANK);
const RESERVED_HELPERS: usize = if PEER_FORK { PEER_THREAD_CAPACITY - 1 }
    else if FORK_VM_COUNT == 0 { 0 } else { EXEC_THREADS - 1 + CORE_THREADS - 1 };
const BASE_HELPERS: usize = RESERVED_HELPERS + if CORE_THREADS > 1 { BASE_THREAD_CAPACITY - 1 } else { 0 };
pub const THREAD_POOL_LIMIT: usize = budget(option_env!("LINUX_THREAD_POOL"), BASE_HELPERS, THREAD_CONTEXT_LIMIT - 1);
const _: () = assert!(THREAD_POOL_LIMIT <= BASE_HELPERS || CORE_THREADS > 1);
const _: () = assert!(MAX_THREAD_CONTEXTS <= THREAD_CONTEXT_LIMIT);
// Execution capacity is independent of the maximum number of live threads.
pub const FORK_VM_VCPU_COUNT: usize = match option_env!("LINUX_WORKER_VCPUS") {
    None => 1,
    Some(n) => match n.as_bytes() { b"" | b"1" => 1, b"2" => 2, _ => panic!("unsupported worker vCPU count") },
};
const _: () = assert!(FORK_VM_VCPU_COUNT == 1 || FORK_VM_COUNT != 0);
pub const APPLICATION_ENDPOINTS: usize = if PEER_FORK { endpoints(EXEC_ENDPOINTS, APPLICATION_CHILDREN) } else { BASE_ENDPOINTS + THREAD_POOL_LIMIT.saturating_sub(RESERVED_HELPERS) };
pub const PEER_ENDPOINTS: usize = endpoints(PEER_THREAD_CAPACITY, PEER_CHILDREN);
// Manager and monitor must assign identical handles for any launch plan.
// The original namespaces end at 44. Reserve a device and up to three
// system banks (initial process, exec and fork), then the requested banks.
pub const RPC_ENDPOINT_BASE: usize = 45;
const BANK_CAPACITY: usize = 3 + ADDITIONAL_PROCESSES + FORK_VM_COUNT + PRIVATE_ETHERNET as usize;
// Scheduling, namespace and unbind operations use the low byte of the
// CPUID leaf. Put those handles first. Reply grants use a 24-bit operand.
pub const FORK_VM_SCHEDULE: usize = RPC_ENDPOINT_BASE + APPLICATION_ENDPOINTS + 1 + BANK_CAPACITY;
pub const ADDITIONAL_SCHEDULE: usize = FORK_VM_SCHEDULE + 2 * FORK_VM_COUNT;
// Each additional process has a service, each with a schedule and namespace.
pub const PEER_RPC_ENDPOINT_HANDLE: usize = ADDITIONAL_SCHEDULE + 4 * ADDITIONAL_PROCESSES;
pub const EXTRA_REPLIES: usize = PEER_RPC_ENDPOINT_HANDLE + PEER_ENDPOINTS + ADDITIONAL_ENDPOINTS;
// FIND_RPC_ENDPOINT returns a 24-bit binding handle. Only schedules and namespaces use the low byte.
const _: () = assert!(PEER_RPC_ENDPOINT_HANDLE <= 256 && REPLY_END <= 1 << 24);
// The first four replies already have handles 16..20.
pub const REPLY_END: usize = EXTRA_REPLIES + APPLICATION_ENDPOINTS + PEER_ENDPOINTS + ADDITIONAL_ENDPOINTS - 4;
pub const SOCKET_ENDPOINTS: usize = maximum(&[APPLICATION_ENDPOINTS, PEER_ENDPOINTS, endpoints(UPSTREAM_ENDPOINTS, UPSTREAM_CHILDREN), endpoints(COMPANION_ENDPOINTS, COMPANION_CHILDREN)]);
const _: () = assert!(SOCKET_ENDPOINTS <= u8::MAX as usize);
pub const fn core_thread_endpoint_index(thread_index: usize) -> usize {
    assert!(thread_index < CORE_THREADS);
    if thread_index == 0 { BASE_THREAD_CAPACITY - 1 } else { EXEC_ENDPOINTS + thread_index - 1 }
}
// The prefork workload shares helper contexts. Leader endpoints retain their
// process identity for fork, exec and descriptor inheritance.
pub const THREAD_POOL_ENDPOINTS: [usize; THREAD_POOL_LIMIT] = {
    let mut endpoints = [0; THREAD_POOL_LIMIT];
    let mut i = 0;
    while i < THREAD_POOL_LIMIT {
        // Prefer the last reserved helpers for smaller pools, then append
        // extra endpoints beyond the worker leaders.
        let helper_index = RESERVED_HELPERS.saturating_sub(THREAD_POOL_LIMIT) + i;
        endpoints[i] = if PEER_FORK { i + 1 }
            else if helper_index >= RESERVED_HELPERS { BASE_ENDPOINTS + helper_index - RESERVED_HELPERS }
            else if helper_index < EXEC_THREADS - 1 { exec_thread_endpoint_index(helper_index + 1) }
            else { core_thread_endpoint_index(helper_index - (EXEC_THREADS - 1) + 1) };
        i += 1;
    }
    endpoints
};
// Each additional destination owns a distinct bank, even when it uses
// the same local thread slots as another process.
pub const UPSTREAM_SERVICE: bool = matches!(option_env!("SECOND_STREAM_IMAGE_FILES"), Some(path) if !path.is_empty());
const fn thread_budget(value: Option<&str>) -> usize {
    budget(value, BASE_THREAD_CAPACITY, THREAD_CONTEXT_LIMIT)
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
pub const UPSTREAM_ENDPOINTS: usize = if UPSTREAM_SERVICE {
    pool_budget(option_env!("SECOND_STREAM_THREADS"), UPSTREAM_CHILDREN)
} else { 0 };
pub const PAIR_COPY: bool = matches!(option_env!("PRIVATE_PAIR_COPY"), Some(mode) if matches!(mode.as_bytes(), b"1"));
const _: () = assert!(!PAIR_COPY || UPSTREAM_SERVICE && FORK_VM_COUNT == 0);
pub const LOOPBACK_SERVICE: bool = matches!(option_env!("LOOPBACK_IMAGE_FILES"), Some(path) if !path.is_empty());
const _: () = assert!(!LOOPBACK_SERVICE || UPSTREAM_SERVICE && !PAIR_COPY);
pub const COMPANION_SERVICE: bool = PAIR_COPY || LOOPBACK_SERVICE;
pub const ADDITIONAL_PROCESSES: usize = UPSTREAM_SERVICE as usize + COMPANION_SERVICE as usize;
pub const COMPANION_ENDPOINTS: usize = if LOOPBACK_SERVICE {
    pool_budget(option_env!("LOOPBACK_THREADS"), COMPANION_CHILDREN)
} else if PAIR_COPY { BASE_THREAD_CAPACITY } else { 0 };
// Each process has a leader on its scheduled vCPU. Additional contexts and
// reply slots are packed independently, with no gaps between allocations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessLayout {
    pub endpoint_index: usize,
    pub threads: usize,
    pub helpers: usize,
    pub first_fork_vm: usize,
    pub fork_vms: usize,
}

impl ProcessLayout {
    pub const fn contexts(&self) -> usize { process_contexts(self.threads) }
    pub const fn endpoints(&self) -> usize { endpoints(self.threads, self.fork_vms) }
    pub fn local(&self, endpoint_index: usize) -> Option<usize> {
        endpoint_index.checked_sub(self.endpoint_index).filter(|&offset| offset < self.endpoints())
    }
}

pub const fn process_layout<const N: usize>(base: usize, budgets: &[(usize, usize)]) -> [ProcessLayout; N] {
    assert!(budgets.len() == N);
    let mut layouts = [ProcessLayout { endpoint_index: base, threads: 0, helpers: 0, first_fork_vm: 0, fork_vms: 0 }; N];
    let mut next = base;
    let mut first_fork_vm = PEER_CHILDREN;
    let mut helpers = 0;
    let mut i = 0;
    while i < N {
        let (threads, fork_vms) = budgets[i];
        assert!(threads <= pool_capacity(fork_vms));
        assert!(threads != 0 && process_contexts(threads) <= MAX_THREAD_CONTEXTS && threads <= SOCKET_ENDPOINTS);
        layouts[i] = ProcessLayout { endpoint_index: next, threads, helpers, first_fork_vm, fork_vms };
        helpers += threads - 1;
        first_fork_vm += fork_vms;
        next = match next.checked_add(layouts[i].endpoints()) { Some(n) => n, None => panic!("endpoint_index overflow") };
        i += 1;
    }
    layouts
}

pub const UPSTREAM_RPC_ENDPOINT_BASE: usize = 2 * SOCKET_ENDPOINTS;
const BUDGETS: &[(usize, usize)] = if COMPANION_SERVICE { &[(UPSTREAM_ENDPOINTS, UPSTREAM_CHILDREN), (COMPANION_ENDPOINTS, COMPANION_CHILDREN)] }
    else if UPSTREAM_SERVICE { &[(UPSTREAM_ENDPOINTS, UPSTREAM_CHILDREN)] } else { &[] };
pub const PROCESS_LAYOUTS: [ProcessLayout; ADDITIONAL_PROCESSES] =
    process_layout(UPSTREAM_RPC_ENDPOINT_BASE, BUDGETS);
pub const ADDITIONAL_ENDPOINTS: usize = match PROCESS_LAYOUTS.last() {
    Some(last) => last.endpoint_index - UPSTREAM_RPC_ENDPOINT_BASE + last.endpoints(),
    None => 0,
};
const _: () = assert!(!UPSTREAM_SERVICE || PRIVATE_ETHERNET && CONTAINER_PROCESS && FORK_VM_VCPU_COUNT == 1);
pub const RPC_ENDPOINT_COUNT: usize = 6 + 2 * SOCKET_ENDPOINTS;
pub const fn exec_thread_endpoint_index(thread_index: usize) -> usize {
    assert!(thread_index < EXEC_THREADS);
    if thread_index == 0 { if CONTAINER_PROCESS { BASE_THREAD_CAPACITY } else { RESERVED_EXEC_ENDPOINT } } else if EXEC_THREADS == 2 { 1 } else { BASE_THREAD_CAPACITY + thread_index - 1 }
}
pub const REPORT_RUNTIME: usize = 360;
pub const REPORT_SCHEDULER: usize = REPORT_RUNTIME + size_of::<u64>();
pub const REPORT_JIT: usize = REPORT_SCHEDULER + 4 * size_of::<u64>();
pub const REPORT_VCPUS: usize = REPORT_JIT + 4 * size_of::<u64>();
pub const REPORT_PROCESS: usize = REPORT_VCPUS + 8;
pub const REPORT_UNSUPPORTED: usize = REPORT_PROCESS + 256;
pub const REPORT_FORK_VMS: usize = REPORT_UNSUPPORTED + 128;
pub const FORK_VM_REPORT_SIZE: usize = 32;
pub const REPORT_EXITS: usize = REPORT_FORK_VMS + FORK_VM_COUNT * FORK_VM_REPORT_SIZE;
const EXIT_BYTES: usize = 128;
pub const REPORT_FORK_VM_CALLS: usize = REPORT_EXITS + EXIT_BYTES;
pub const FORK_VM_CALL_BYTES: usize = 256;
pub const REPORT_ALLOCATION_FAILURES: usize = REPORT_FORK_VM_CALLS + FORK_VM_COUNT * FORK_VM_CALL_BYTES;
pub const ALLOCATION_FAILURE_BYTES: usize = 64;
pub const REPORT_CORE_CALLS: usize = REPORT_ALLOCATION_FAILURES + FORK_VM_COUNT * ALLOCATION_FAILURE_BYTES;
pub const CORE_CALL_BYTES: usize = CORE_THREADS * 16;
pub const REPORT_EPT: usize = REPORT_CORE_CALLS + CORE_CALL_BYTES;
pub const REPORT_BYTES: usize = REPORT_EPT + 24;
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
    + (UPSTREAM_SERVICE && !PAIR_COPY) as usize + LOOPBACK_SERVICE as usize;
pub const STREAM_BASE: usize = SOCKET_BASE + 2 * SOCKET_ENDPOINTS * 4096;
pub const EXTRA_STREAM_CONNECTIONS: usize = budget(option_env!("EXTRA_STREAM_CONNECTIONS"), 2, 16);
const _: () = assert!(EXTRA_STREAM_CONNECTIONS >= 2);
pub const STREAM_ENDPOINT_PAGES: usize = 2 + EXTRA_STREAM_CONNECTIONS;
pub const STREAM_PAGES: usize = REGION_PAGES * 2 * STREAM_ENDPOINT_PAGES;
const _: () = assert!(STREAM_BASE + STREAM_PAGES * 4096 <= 0x400000);
pub const REGION_BASE: usize = BASE + RpcDirection::SocketCall.index() * 4096;
pub const RPC_ENDPOINT_END: usize = REGION_BASE + REGION_PAGES * 4096;
pub const TEST_REPORT: usize = RPC_ENDPOINT_END;
pub const MAC_BYTES: usize = 6;
const ETHERNET_HEADER: usize = 2 * MAC_BYTES + 2;
pub const FRAME_CAPACITY: usize = 2048;
pub const MAX_FRAME: usize = MAC_BYTES + FRAME_CAPACITY;

// Service/app wire format: sequence, request-only payload length, then prefix.
pub const TOKEN_BYTES: usize = size_of::<u64>();
pub const PREFIX_START: usize = TOKEN_BYTES + size_of::<u16>();
pub const PREFIX_BYTES: usize = 4;
pub const REQUEST_LIMIT_BYTES: usize = 1024;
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
pub enum ComponentKind {
    ResourceManager,
    Service,
    NicDriver,
    Process(ProcessGrants),
}

/// Resources assigned to an image. Pooled helpers have separate reply
/// grants, so the image's thread and reply counts can differ.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ImageGrant {
    pub layout_index: Option<usize>,
    pub threads: usize,
    pub can_exec: bool,
    replies: usize,
}

impl ImageGrant {
    pub const fn from_layout(index: usize, layouts: &[ProcessLayout]) -> Option<Self> {
        if index >= layouts.len() { return None; }
        let layout = &layouts[index];
        Some(Self {
            layout_index: Some(index),
            threads: layout.contexts(),
            can_exec: layout.fork_vms != 0,
            replies: layout.threads,
        })
    }
}

/// Static grants for an address space. These survive thread switches and
/// are independent of the lifecycle tracked by the scheduler.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ProcessGrants {
    pub image: Option<ImageGrant>,
    pub fork_vm: Option<usize>,
    replies: ReplyGrant,
    pub contexts: usize,
    pub can_exec: bool,
    pub private_low_image: bool,
    closes_stream: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplyGrant {
    Response,
    AuxiliaryResponse,
    PerVcpu,
    LeaderRange(usize),
    ThreadGroup { leader: usize, helpers: usize },
    Single(usize),
}

pub const AUXILIARY_ENDPOINT: usize = BASE_THREAD_CAPACITY - 1;
pub const RESERVED_EXEC_ENDPOINT: usize = 2;

// The worker's vfork child uses a separate process table on the worker's endpoint.
pub const SUBPROCESS_TABLE: usize = 2;
pub const FORK_GROUP_ENABLED: bool = option_env!("LAUNCH_FORK_GROUP").is_some();
pub const EXEC_GENERATION: u32 = 1 << 31;
pub const EXEC_CHILD: bool = option_env!("LAUNCH_EXEC").is_some();
// All exec threads share one scheduling grant. Larger groups get separate
// service request channels after the original four endpoints.
pub const EXEC_THREADS: usize = budget(option_env!("LINUX_EXEC_THREADS"), 1, THREAD_CONTEXT_LIMIT);
const _: () = assert!(EXEC_THREADS == 1 || EXEC_CHILD);
const _: () = assert!(!EXEC_CHILD || FORK_GROUP_ENABLED || CONTAINER_PROCESS);
const _: () = assert!(!CONTAINER_PROCESS || EXEC_CHILD && EXEC_THREADS == 1 && CORE_THREADS == 1);
pub const FILE_LOCK_CONTENTION_TEST: bool = option_env!("LAUNCH_CONTENTION").is_some();
pub const FILE_RECOVERY_TEST: bool = option_env!("LAUNCH_RECOVERY").is_some();
impl ComponentKind {
    pub const fn fork_vm_index(self) -> Option<usize> {
        match self {
            Self::Process(grants) => grants.fork_vm,
            _ => None,
        }
    }

    pub const fn image_grant(self) -> Option<ImageGrant> {
        match self {
            Self::Process(grants) => grants.image,
            _ => None,
        }
    }

    pub const fn application_endpoint_index(self) -> Option<usize> {
        let Self::Process(grants) = self else { return None };
        grants.application_endpoint_index()
    }

    pub fn accepts_reply(self, endpoint_index: usize, vcpu_index: usize, roles: &[Self]) -> bool {
        let Self::Process(grants) = self else { return false };
        grants.accepts_reply(endpoint_index, vcpu_index, roles)
    }

    pub const fn uses_linux_shim(self) -> bool {
        self.application_endpoint_index().is_some()
    }

    pub const fn stream_writer_endpoint(self) -> Option<usize> {
        match self {
            Self::Process(grants) if grants.closes_stream => grants.application_endpoint_index(),
            _ => None,
        }
    }
}

impl ProcessGrants {
    // Native processes publish directly to their granted RPC page.
    pub const RESPONSE: Self = Self { replies: ReplyGrant::Response, ..Self::single(0) };
    pub const AUXILIARY_RESPONSE: Self = Self { replies: ReplyGrant::AuxiliaryResponse, ..Self::single(0) };

    pub const APPLICATION: Self = Self {
        replies: ReplyGrant::PerVcpu,
        contexts: APPLICATION_THREADS,
        can_exec: FORK_GROUP_ENABLED,
        private_low_image: CONTAINER_PROCESS,
        ..Self::single(0)
    };

    pub const FORK_GROUP: Self = Self {
        replies: ReplyGrant::ThreadGroup {
            leader: core_thread_endpoint_index(0),
            helpers: if CORE_THREADS > 1 { core_thread_endpoint_index(1) } else { 0 },
        },
        contexts: CORE_THREADS,
        can_exec: FORK_GROUP_ENABLED,
        ..Self::single(0)
    };

    pub const EXEC_GROUP: Self = Self {
        replies: ReplyGrant::ThreadGroup {
            leader: exec_thread_endpoint_index(0),
            helpers: if EXEC_THREADS > 1 { exec_thread_endpoint_index(1) } else { 0 },
        },
        contexts: EXEC_THREADS,
        can_exec: FORK_GROUP_ENABLED || CONTAINER_PROCESS,
        private_low_image: CONTAINER_PROCESS,
        ..Self::single(0)
    };

    pub const SHARED_POOL: Self = Self::from_image(POOLED_IMAGE);
    pub const RESERVED_EXEC: Self = Self::single(RESERVED_EXEC_ENDPOINT);

    pub const fn single(index: usize) -> Self {
        Self {
            image: None,
            fork_vm: None,
            replies: ReplyGrant::Single(index),
            contexts: 1,
            can_exec: false,
            private_low_image: false,
            closes_stream: false,
        }
    }

    pub const fn from_image(image: ImageGrant) -> Self {
        Self {
            image: Some(image),
            replies: ReplyGrant::LeaderRange(image.replies),
            contexts: image.threads,
            can_exec: image.can_exec,
            private_low_image: CONTAINER_PROCESS,
            ..Self::single(0)
        }
    }

    pub const fn for_fork_vm(index: usize) -> Self {
        Self {
            fork_vm: Some(index),
            contexts: MAX_THREAD_CONTEXTS,
            can_exec: FORK_GROUP_ENABLED || PEER_FORK,
            private_low_image: true,
            ..Self::single(fork_vm_endpoint_index(local_fork_vm(index)))
        }
    }

    pub const fn stream_writer() -> Self {
        Self { closes_stream: true, ..Self::single(AUXILIARY_ENDPOINT) }
    }

    const fn application_endpoint_index(self) -> Option<usize> {
        Some(match self.replies {
            ReplyGrant::Response | ReplyGrant::AuxiliaryResponse => return None,
            ReplyGrant::PerVcpu | ReplyGrant::LeaderRange(_) => 0,
            ReplyGrant::ThreadGroup { leader, .. } | ReplyGrant::Single(leader) => leader,
        })
    }

    fn accepts_reply(self, endpoint: usize, vcpu: usize, components: &[ComponentKind]) -> bool {
        match self.replies {
            ReplyGrant::Response | ReplyGrant::AuxiliaryResponse => false,
            ReplyGrant::PerVcpu => vcpu < application_endpoint_capacity(components)
                && endpoint == application_thread_endpoint_index(vcpu),
            ReplyGrant::LeaderRange(count) => vcpu == 0 && endpoint < count,
            ReplyGrant::ThreadGroup { leader, helpers } => endpoint == leader ||
                endpoint.checked_sub(helpers).is_some_and(|offset| offset < self.contexts.saturating_sub(1)),
            ReplyGrant::Single(index) => endpoint == index,
        }
    }
}

pub fn application_endpoint_capacity(roles: &[ComponentKind]) -> usize {
    if EXEC_THREADS == 2 && roles.contains(&ComponentKind::Process(ProcessGrants::EXEC_GROUP)) { return 1; }
    if APPLICATION_THREADS > BASE_THREAD_CAPACITY && roles.contains(&ComponentKind::Process(ProcessGrants::EXEC_GROUP))
        && roles.iter().filter_map(|role| role.application_endpoint_index()).all(|i| i == 0 || i >= BASE_THREAD_CAPACITY) {
        return APPLICATION_THREADS;
    }
    roles.iter().filter_map(|role| role.application_endpoint_index())
        .filter(|endpoint_index| *endpoint_index != 0).min().unwrap_or(BASE_THREAD_CAPACITY)
}

#[test]
fn thread_groups_route_exactly_the_configured_replies() {
    for endpoint in (0..SOCKET_ENDPOINTS).chain([usize::MAX]) {
        let exec = ComponentKind::Process(ProcessGrants::EXEC_GROUP);
        let fork = ComponentKind::Process(ProcessGrants::FORK_GROUP);
        assert_eq!(exec.accepts_reply(endpoint, 0, &[]),
            (0..EXEC_THREADS).any(|i| exec_thread_endpoint_index(i) == endpoint));
        assert_eq!(fork.accepts_reply(endpoint, 0, &[]),
            (0..CORE_THREADS).any(|i| core_thread_endpoint_index(i) == endpoint));
    }
}

#[test]
fn replies_are_bounded_by_the_granted_image() {
    let layouts = process_layout::<2>(0, &[(1, 0), (2, 0)]);
    let accepts = |image, endpoint, vcpu| {
        ImageGrant::from_layout(image, &layouts).is_some_and(|grant|
            ProcessGrants::from_image(grant).accepts_reply(endpoint, vcpu, &[]))
    };
    assert!(accepts(0, 0, 0));
    assert!(!accepts(0, 1, 0));
    assert!(accepts(1, 1, 0));
    assert!(!accepts(1, 2, 0));
    assert!(!accepts(1, 0, 1));
    assert!(!accepts(2, 0, 0));
}

#[test]
fn native_processes_publish_only_to_their_granted_response_page() {
    for (grant, response) in [
        (ProcessGrants::RESPONSE, RpcDirection::Response),
        (ProcessGrants::AUXILIARY_RESPONSE, RpcDirection::AuxiliaryResponse),
    ] {
        let process = ComponentKind::Process(grant);
        assert!(!process.uses_linux_shim());
        assert!(!process.accepts_reply(0, 0, &[process]));
        for direction in RpcDirection::ALL {
            assert_eq!(direction.guest_writer() == Some(process), direction.index() == response.index());
        }
    }
}

#[test]
fn stream_close_authority_is_independent_of_endpoint_number() {
    use ComponentKind::Process;
    let writer = Process(ProcessGrants::stream_writer());
    let client = Process(ProcessGrants::single(AUXILIARY_ENDPOINT));
    assert_eq!(writer.application_endpoint_index(), client.application_endpoint_index());
    assert_eq!(writer.stream_writer_endpoint(), Some(AUXILIARY_ENDPOINT));
    assert_eq!(client.stream_writer_endpoint(), None);
    for component in [ComponentKind::ResourceManager, ComponentKind::NicDriver,
        ComponentKind::Service, ComponentKind::Process(ProcessGrants::RESPONSE), ComponentKind::Process(ProcessGrants::AUXILIARY_RESPONSE)] {
        assert!(!component.uses_linux_shim());
        assert_eq!(component.application_endpoint_index(), None);
        assert!(!component.accepts_reply(AUXILIARY_ENDPOINT, 0, &[component]));
        assert_eq!(component.stream_writer_endpoint(), None);
    }
}

#[test]
fn private_endpoint_bank_leave_space_for_report_and_dma() {
    assert_eq!(REGION_BASE, RpcDirection::AuxiliaryResponse.address() + 4096);
    assert!(TEST_REPORT + 4096 <= DMA_BASE);
    assert!(DMA_BASE + DMA_BYTES <= 0x1c0000);
}

#[test]
fn expanded_endpoint_bank_never_cover_grants_or_the_driver_stack() {
    assert_eq!(RpcDirection::SocketCall.address(), SOCKET_BASE);
    let bytes = SOCKET_ENDPOINTS * 4096;
    assert_eq!(RpcDirection::SocketReturn.address(), SOCKET_BASE + bytes);
    assert!(SOCKET_BASE + 2 * bytes <= 0x400000);
    assert!(SOCKET_BASE >= SERVICE_INDEX_BASE && SOCKET_BASE >= DMA_BASE + DMA_BYTES);
}

#[test]
fn application_socket_grant_excludes_sibling_endpoints() {
    assert_eq!(application_endpoint_capacity(&[ComponentKind::Process(ProcessGrants::RESPONSE), ComponentKind::Process(ProcessGrants::APPLICATION)]), BASE_THREAD_CAPACITY);
    assert_eq!(application_endpoint_capacity(&[ComponentKind::Process(ProcessGrants::stream_writer()), ComponentKind::Process(ProcessGrants::APPLICATION)]), BASE_THREAD_CAPACITY - 1);
    assert_eq!(application_endpoint_capacity(&[ComponentKind::Process(ProcessGrants::single(AUXILIARY_ENDPOINT)), ComponentKind::Process(ProcessGrants::APPLICATION), ComponentKind::Process(ProcessGrants::RESERVED_EXEC)]), 2);
}

#[test]
fn exec_thread_endpoint_bank_fit_the_image_and_do_not_overlap_other_processes() {
    let mut used = [false; SOCKET_ENDPOINTS];
    let main = application_endpoint_capacity(&[ComponentKind::Process(ProcessGrants::EXEC_GROUP), ComponentKind::Process(ProcessGrants::APPLICATION), ComponentKind::Process(ProcessGrants::FORK_GROUP)]);
    used[..main].fill(true);
    used[ComponentKind::Process(ProcessGrants::FORK_GROUP).application_endpoint_index().unwrap()] = true;
    for thread_index in 0..EXEC_THREADS {
        let endpoint_index = exec_thread_endpoint_index(thread_index);
        assert!(!used[endpoint_index]);
        used[endpoint_index] = true;
    }
    for thread_index in 1..CORE_THREADS {
        let endpoint_index = core_thread_endpoint_index(thread_index);
        assert!(!used[endpoint_index]);
        used[endpoint_index] = true;
    }
    let mut tables = [false; PROCESS_TABLES];
    for table in [0, SUBPROCESS_TABLE, BASE_THREAD_CAPACITY - 1] { tables[table] = true; }
    for fork_vm in 0..MAX_FORK_VMS_PER_BANK {
        assert!(!core::mem::replace(&mut used[fork_vm_endpoint_index(fork_vm)], true));
        assert!(!core::mem::replace(&mut tables[fork_vm_table(fork_vm)], true));
        assert!(!THREAD_POOL_ENDPOINTS.contains(&fork_vm_endpoint_index(fork_vm)));
    }
    for fork_vm in 0..FORK_VM_COUNT {
        let fork_vm_endpoint = fork_vm_endpoint_index(local_fork_vm(fork_vm));
        for endpoint_index in 0..SOCKET_ENDPOINTS {
            assert_eq!(ComponentKind::Process(ProcessGrants::for_fork_vm(fork_vm)).accepts_reply(endpoint_index, 0, &[]), endpoint_index == fork_vm_endpoint);
        }
    }
    for (i, &endpoint) in THREAD_POOL_ENDPOINTS.iter().enumerate() {
        assert!(endpoint < SOCKET_ENDPOINTS);
        assert!(!THREAD_POOL_ENDPOINTS[..i].contains(&endpoint));
    }
    assert!(RPC_ENDPOINT_END <= DMA_BASE); // DMA region in guest_layout.ld
    assert!(RPC_ENDPOINT_END <= TEST_REPORT && TEST_REPORT + 4096 <= DMA_BASE);
}

#[derive(Clone, Copy)]
pub enum RpcDirection {
    Rx,
    Tx,
    Request,
    Response,
    AuxiliaryRequest,
    AuxiliaryResponse,
    SocketCall,
    SocketReturn,
}
// Each physical endpoint in a bank occupies one aligned EPT page. A
// monitor-written request is the only direction without a guest writer.
const _: () = {
    assert!(BASE % 4096 == 0 && REGION_BASE == BASE + RpcDirection::SocketCall.index() * 4096);
    let mut assigned = [false; RPC_ENDPOINT_COUNT];
    let mut i = 0;
    while i < RpcDirection::ALL.len() {
        let d = RpcDirection::ALL[i];
        assert!(d.guest_writer().is_none() == matches!(d, RpcDirection::SocketCall));
        assert!(d.reverse().reverse() as usize == d as usize);
        assert!(d.reverse().pages() == d.pages());
        let mut page_index = 0;
        while page_index < d.pages() {
            let index = d.index() + page_index;
            assert!(!assigned[index]);
            assigned[index] = true;
            page_index += 1;
        }
        i += 1;
    }
    let mut page = 0;
    while page < RPC_ENDPOINT_COUNT {
        assert!(assigned[page]);
        page += 1;
    }
};

impl RpcDirection {
    pub const ALL: [Self; 8] = [
        Self::Rx,
        Self::Tx,
        Self::Request,
        Self::Response,
        Self::AuxiliaryRequest,
        Self::AuxiliaryResponse,
        Self::SocketCall,
        Self::SocketReturn,
    ];
    pub const fn address(self) -> usize {
        match self {
            Self::SocketCall => SOCKET_BASE,
            Self::SocketReturn => SOCKET_BASE + SOCKET_ENDPOINTS * 4096,
            _ => BASE + self.index() * 4096,
        }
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
    pub const fn guest_writer(self) -> Option<ComponentKind> {
        Some(match self {
            Self::Rx => ComponentKind::NicDriver,
            Self::Tx | Self::Request | Self::AuxiliaryRequest => ComponentKind::Service,
            Self::Response => ComponentKind::Process(ProcessGrants::RESPONSE),
            Self::AuxiliaryResponse => ComponentKind::Process(ProcessGrants::AUXILIARY_RESPONSE),
            Self::SocketCall => return None,
            Self::SocketReturn => ComponentKind::Service,
        })
    }
    pub const fn reverse(self) -> Self {
        match self {
            Self::Rx => Self::Tx,
            Self::Tx => Self::Rx,
            Self::Request => Self::Response,
            Self::Response => Self::Request,
            Self::AuxiliaryRequest => Self::AuxiliaryResponse,
            Self::AuxiliaryResponse => Self::AuxiliaryRequest,
            Self::SocketCall => Self::SocketReturn,
            Self::SocketReturn => Self::SocketCall,
        }
    }
    pub fn permits(self, size: usize) -> bool {
        match self {
            Self::Rx => ((MAC_BYTES + ETHERNET_HEADER)..=MAX_FRAME).contains(&size),
            Self::Tx => (ETHERNET_HEADER..=FRAME_CAPACITY).contains(&size),
            Self::SocketCall => (32..=32 + SOCKET_PAYLOAD).contains(&size),
            Self::SocketReturn => (8..=8 + SOCKET_PAYLOAD).contains(&size),
            Self::Request => size == REQUEST_BYTES,
            Self::Response => size == RESPONSE_BYTES,
            Self::AuxiliaryRequest | Self::AuxiliaryResponse => {
                (TOKEN_BYTES + 1..=TOKEN_BYTES + REQUEST_LIMIT_BYTES).contains(&size)
            }
        }
    }
}
// Package slots occupy fds 24..32. Each service-owned slot publishes the
// one-based manifest index and 32-bit read cursor together, so recycling a
// descriptor also resets its offset. The monitor checks the manifest on use.
pub const PROC_MAPS_INDEX: usize = u32::MAX as usize - 1;
// Worker command lines reuse the package descriptor cursor. The monitor
// resolves these synthetic indices only within the caller's endpoint bank.
pub const CMDLINE_BASE: usize = 1 << 31;
pub fn command_index(pid: u32) -> Option<usize> {
    let index = CMDLINE_BASE + pid as usize;
    (pid != 0 && index < PROC_MAPS_INDEX).then_some(index)
}
pub const RIGHTS_LIMIT: usize = 8;
