// SPDX-License-Identifier: GPL-2.0-only
//! Guest addresses, role assignments and capacity budgets shared with the linker.
use core::mem::size_of;
pub use crate::launch_config;
pub use launch_config::{budget, NetworkGrant, BASE_THREAD_CAPACITY, THREAD_CONTEXT_LIMIT, LAUNCH};

pub const CORE_THREADS: usize = LAUNCH.linux_core_threads;
const _: () = assert!(CORE_THREADS == 1 || EXEC_CHILD);
// Only the service maps socket RPC pages. Its second 2 MiB directory
// slot is free between private low memory and the mounted storage grant.
pub const BASE: usize = 0x160000;
pub const SOCKET_BASE: usize = 0x200000;
pub const DMA_BASE: usize = 0x180000;
pub const DMA_BYTES: usize = 17 * 4096;
// The service and driver use separate private memory at this address.
pub const TEMP_BLOCK_BASE: usize = DMA_BASE;
pub const PRIVATE_ETHERNET: bool = matches!(LAUNCH.workload_network, NetworkGrant::Private);
pub const PEER_THREAD_CAPACITY: usize = if PRIVATE_ETHERNET {
    thread_budget(LAUNCH.peer_threads)
} else { 0 };
pub const PROCESS_TABLES: usize = if CORE_THREADS > 1 { fork_vm_table(MAX_FORK_VMS_PER_BANK) } else if MAX_FORK_VMS_PER_BANK > 1 { BASE_THREAD_CAPACITY + MAX_FORK_VMS_PER_BANK } else { BASE_THREAD_CAPACITY + LAUNCH.container as usize };
// The endpoint ABI reserves the largest table ID for an unbound endpoint.
const _: () = assert!(PROCESS_TABLES <= u16::MAX as usize);
const fn maximum(values: &[usize]) -> usize {
    let mut largest = 0;
    let mut i = 0;
    while i < values.len() {
        if values[i] > largest { largest = values[i]; }
        i += 1;
    }
    largest
}
// The TSS layout limits one process. Helpers in a fork pool can instead
// belong to different processes with independent TSS and thread indices.
const fn process_contexts(threads: usize) -> usize {
    if threads > THREAD_CONTEXT_LIMIT { THREAD_CONTEXT_LIMIT } else { threads }
}

const fn pool_capacity(fork_vms: usize) -> usize {
    1 + (fork_vms + 1) * (THREAD_CONTEXT_LIMIT - 1)
}

const fn pool_budget(value: launch_config::ResourceBudget, fork_vms: usize) -> usize {
    if fork_vms == 0 { return thread_budget(value); }
    value.resolve(BASE_THREAD_CAPACITY, pool_capacity(fork_vms))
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
pub const APPLICATION_THREADS: usize = LAUNCH.application_threads;
const _: () = assert!(APPLICATION_THREADS == BASE_THREAD_CAPACITY || (LAUNCH.container
    && APPLICATION_THREADS >= BASE_THREAD_CAPACITY && CORE_THREADS == 1 && EXEC_THREADS == 1));
pub const fn application_thread_endpoint_index(thread_index: usize) -> usize {
    if LAUNCH.container && thread_index >= BASE_THREAD_CAPACITY { thread_index + 1 } else { thread_index }
}
const EXEC_ENDPOINTS: usize = if LAUNCH.container { APPLICATION_THREADS + 1 } else if EXEC_THREADS > 2 { BASE_THREAD_CAPACITY + EXEC_THREADS - 1 } else { BASE_THREAD_CAPACITY };
pub const APPLICATION_CHILDREN: usize = if CORE_THREADS == 1 { LAUNCH.application_fork_vms } else { 0 };
pub const PEER_CHILDREN: usize = LAUNCH.peer_fork_vms;
const UPSTREAM_CHILDREN: usize = LAUNCH.upstream_fork_vms;
// Replicas get independent process tables sized from the same launch budget.
const COMPANION_CHILDREN: usize = if PAIR_COPY { APPLICATION_CHILDREN } else { LAUNCH.loopback_fork_vms };
const _: () = assert!(UPSTREAM_CHILDREN == 0 || UPSTREAM_SERVICE);
const _: () = assert!(LAUNCH.loopback_fork_vms == 0 || LOOPBACK_SERVICE);
// Append primary workers so adding them leaves the other banks' VM indices stable.
const SERVICE_FORK_VMS: usize = PEER_CHILDREN + UPSTREAM_CHILDREN + COMPANION_CHILDREN;
// Helpers lease independent endpoints when fork VMs share the pool.
// Resolve this once alongside the other image budgets.
const POOLED_IMAGE: ImageBudget = ImageBudget {
    layout_index: None,
    threads: PEER_THREAD_CAPACITY,
    can_exec: LAUNCH.container,
    replies: if LAUNCH.has_fork_pool() { 1 } else { PEER_THREAD_CAPACITY },
};

pub const fn is_application_fork_vm(fork_vm: usize) -> bool {
    APPLICATION_CHILDREN != 0 && fork_vm >= SERVICE_FORK_VMS && fork_vm < FORK_VM_COUNT
}
// Native service page tables end below this page, including the mounted
// storage directory and tail table. Only the library segment maps it.
pub const SERVICE_LIBRARY_BASE: usize = 0xb000;
// Leave room for the service startup frame, nested calls and a guard below the stack.
// Services without a mount share the same image and use the low stack.
pub const EVENT_DESCRIPTORS: usize = LAUNCH.event_descriptors.resolve(
    1024,
    u16::MAX as usize,
);
// Every process can allocate a distinct object for each event descriptor.
// A recipe may explicitly share a smaller pool across those tables.
pub const EVENT_OBJECTS: usize = LAUNCH.event_objects.resolve(
    EVENT_DESCRIPTORS * (1 + MAX_FORK_VMS_PER_BANK), u16::MAX as usize,
);
pub const LOCAL_STREAM_BUFFERS: usize = LAUNCH.local_stream_buffers.resolve(EVENT_OBJECTS, EVENT_OBJECTS);
// Includes each description, two watches, queued rights and discard tracking.
// The service verifies the bound against the actual Rust types.
const QUEUED_RIGHTS_BYTES: usize = EVENT_OBJECTS * RIGHTS_LIMIT * 4;
pub const EVENT_METADATA_BYTES: usize = EVENT_OBJECTS * 512 + QUEUED_RIGHTS_BYTES;
// A process can name every local socket. Unlinked names release capacity
// independently of open descriptions, so recipes may budget more or fewer.
pub const UNIX_NAMES: usize = LAUNCH.unix_socket_names.resolve(EVENT_DESCRIPTORS, usize::MAX);
pub const UNIX_NAME_BYTES: usize = UNIX_NAMES * (144 + size_of::<[i64; 2]>());
const EVENT_STORAGE_BYTES: usize = EVENT_METADATA_BYTES + UNIX_NAME_BYTES
    + LOCAL_STREAM_BUFFERS * (LOCAL_SOCKET_BYTES.next_multiple_of(4) + 8);
pub const PIPE_BUFFERS: usize = LAUNCH.pipe_buffers.resolve(EVENT_DESCRIPTORS / 2, EVENT_OBJECTS / 2);
const _: () = assert!(EVENT_DESCRIPTORS >= 16 && EVENT_DESCRIPTORS % 2 == 0 && EVENT_OBJECTS >= EVENT_DESCRIPTORS);

// One parked request per endpoint and one byte ring with two cursors per pipe.
// The service checks this estimate against the compiled SocketBuffers layout.
const fn socket_buffer_bytes(endpoints: usize, pipes: usize, payload: usize) -> usize {
    endpoints * payload + pipes * (payload + 2 * core::mem::size_of::<u32>())
}
pub const SOCKET_STACK_RESERVE: usize = if STACK_SOCKET_BUFFERS {
    socket_buffer_bytes(SOCKET_ENDPOINTS, PIPE_BUFFERS, SOCKET_PAYLOAD)
} else { 0 };
pub const MIN_SERVICE_STACK_BYTES: usize = 440 * 1024 + SOCKET_STACK_RESERVE;
// Mounted services keep inode and descriptor metadata on the stack even
// without fork workers. Decide the layout before per-service mount selection.
const fn mounted(size: Option<&str>) -> bool {
    matches!(size, Some(value) if !value.is_empty())
}
pub const LARGE_SERVICE_STACK: bool = FORK_VM_COUNT != 0
    || CORE_THREADS > 1
    || RUNTIME_TMPFS_PAGES != 0
    || EVENT_STORAGE_BYTES > 256 * 1024
    || mounted(LAUNCH.workload_tmpfs_path)
    || mounted(LAUNCH.peer_tmpfs_path)
    || mounted(LAUNCH.loopback_tmpfs_path)
    || mounted(LAUNCH.workload_tmpfs_mib)
    || mounted(LAUNCH.peer_tmpfs_mib)
    || mounted(LAUNCH.loopback_tmpfs_mib);
const DEFAULT_TMPFS_FILE_COUNT: usize = 192;
pub const MOUNT_OPEN_FILES: usize = 8;
// The stack reserves a MiB per tier, including construction copies. Only
// simultaneous open descriptions use u16 indices. Inodes use usize.
const SERVICE_WINDOW_BYTES: usize = 2usize << 30;
const MOUNT_ENTRIES: usize = (SERVICE_WINDOW_BYTES >> 20) * DEFAULT_TMPFS_FILE_COUNT;

pub const fn tmpfs_file_count(value: Option<&str>, mib: Option<&str>) -> usize {
    let pages = mount_pages(mib);
    // Large stacks provide two file records per metadata unit. Allow one
    // nonempty file per payload page, subject to the shared service layout.
    let desired = maximum(&[DEFAULT_TMPFS_FILE_COUNT, pages / 2]);
    let default = if desired > AUTO_METADATA_UNITS { AUTO_METADATA_UNITS } else { desired };
    let count = budget(value, default, MOUNT_ENTRIES);
    assert!(count >= 32);
    count
}

pub const fn tmpfs_directory_count(files: usize, dirs: launch_config::ResourceBudget) -> usize {
    let count = dirs.resolve(files / 2, MOUNT_ENTRIES);
    assert!(count >= 16);
    count
}

// The stack estimate already includes one directory per two base files.
// Charge excess directories at the full file rate, including startup copies.
const fn metadata_units(files: Option<&str>, mib: Option<&str>, dirs: launch_config::ResourceBudget) -> usize {
    let files = tmpfs_file_count(files, mib);
    files + tmpfs_directory_count(files, dirs).saturating_sub(files / 2)
}

const MAX_METADATA_UNITS: usize = maximum(&[
    RUNTIME_TMPFS_FILES,
    metadata_units(LAUNCH.workload_tmpfs_files, LAUNCH.workload_tmpfs_mib, LAUNCH.workload_tmpfs_dirs),
    metadata_units(LAUNCH.peer_tmpfs_files, LAUNCH.peer_tmpfs_mib, LAUNCH.peer_tmpfs_dirs),
    metadata_units(LAUNCH.loopback_tmpfs_files, LAUNCH.loopback_tmpfs_mib, LAUNCH.loopback_tmpfs_dirs),
]);

// All services and the monitor must agree on the offset of the first data
// block, including services whose own mount is smaller than the largest.
const fn metadata_stack_bytes(files: usize) -> usize {
    let tiers = files.div_ceil(DEFAULT_TMPFS_FILE_COUNT);
    tiers.next_power_of_two() << 20
}

// Wide records scale with endpoint count. Keep their backing storage out
// of the fixed low image when the service has a guarded stack grant.
pub const STACK_SOCKET_BUFFERS: bool = LARGE_SERVICE_STACK
    && (SOCKET_PAYLOAD > 1024 || socket_buffer_bytes(SOCKET_ENDPOINTS, PIPE_BUFFERS, SOCKET_PAYLOAD) >= 48 * 1024);
// One open FIFO consumes one descriptor and one writable inode. Include
// its atomic write buffer, cursors, open generations and allocation state.
pub const NAMED_PIPE_BYTES: usize = 4096 + 32;
const fn stack_with_metadata(units: usize) -> usize {
    let wide = LAUNCH.workload_tmpfs_path_bytes.resolve(112, 256) > 112 || STACK_SOCKET_BUFFERS;
    let base = maximum(&[metadata_stack_bytes(units), if wide { 2 << 20 } else { 1 << 20 }]);
    // Construction can hold both the service and its return value.
    // Include per-process open descriptions and descriptor tables as
    // well as event objects, whose budget is shared across processes.
    // The stack guard policy leaves half the stack for nested calls.
    // Account for both live copies of the per-object descriptor batches.
    let named_pipes = EVENT_DESCRIPTORS * NAMED_PIPE_BYTES;
    let tables = QUEUED_RIGHTS_BYTES + PROCESS_TABLES * EVENT_DESCRIPTORS * 128 + named_pipes;
    // Each connection can carry two outbound TCP states and listener state.
    let stream_bytes = (1 + EXTRA_STREAM_CONNECTIONS) * 8192;
    service_stack_bytes(base, SOCKET_STACK_RESERVE + 2 * (EVENT_STORAGE_BYTES + tables + stream_bytes))
}

// The monitor and all service images need the same stack footprint.
const AUTO_METADATA_UNITS: usize = {
    let pages = maximum(&[
        mount_pages(LAUNCH.workload_tmpfs_mib),
        mount_pages(LAUNCH.peer_tmpfs_mib),
        mount_pages(LAUNCH.loopback_tmpfs_mib),
    ]);
    let fixed = SERVICE_STORAGE_BASE + SERVICE_DIRECTORY_BYTES
        + RUNTIME_TMPFS_BYTES.next_multiple_of(4096) + pages * (4096 + 2 * size_of::<usize>());
    let mut units = DEFAULT_TMPFS_FILE_COUNT;
    while fixed + stack_with_metadata(units * 2) <= SERVICE_WINDOW_BYTES {
        units *= 2;
    }
    units
};
pub const SERVICE_STACK_BYTES: usize = if LARGE_SERVICE_STACK {
    stack_with_metadata(MAX_METADATA_UNITS)
} else { 0 };

// The two service page directories cover 2 GiB. Storage follows the
// guarded stack at 4 MiB and uses two index words per 4 KiB data block.
// A private directory workspace precedes the optional high stack. Neither
// region belongs to the tmpfs grant shared with application VMs.
pub const SERVICE_DIRECTORY_BYTES: usize = 4 * crate::resource_manager_calls::IMPORT_BYTES;
// Runtime pairs lease a private file pool alongside the directory. Charge
// only payload pages to the launch, keeping allocator links private.
pub const RUNTIME_TMPFS_FILES: usize = if PRIVATE_ETHERNET && !LAUNCH.container {
    EVENT_DESCRIPTORS
} else { 0 };
pub const RUNTIME_TMPFS_PAGES: usize = if PRIVATE_ETHERNET && !LAUNCH.container {
    1024
} else { 0 };
const RUNTIME_TMPFS_BYTES: usize = RUNTIME_TMPFS_PAGES * (4096 + 8 * 2 * size_of::<usize>());
pub const SERVICE_PRIVATE_BYTES: usize = SERVICE_DIRECTORY_BYTES + RUNTIME_TMPFS_BYTES.next_multiple_of(4096) + SERVICE_STACK_BYTES;
pub const SERVICE_STORAGE_BASE: usize = 4 << 20;
pub const TMPFS_BYTES_PER_MIB: usize = 256 * (4096 + 2 * size_of::<usize>());
pub const MAX_TMPFS_MIB: usize =
    (SERVICE_WINDOW_BYTES - SERVICE_STORAGE_BASE - SERVICE_PRIVATE_BYTES) / TMPFS_BYTES_PER_MIB;

#[test]
fn metadata_accounts_for_large_directory_grants() {
    use launch_config::ResourceBudget;
    let dirs = ResourceBudget::parse(Some("4096"));
    assert_eq!(tmpfs_directory_count(8192, dirs), 4096);
    assert_eq!(metadata_units(Some("8192"), None, dirs), 8192);
    assert_eq!(metadata_units(Some("192"), None, dirs), 4192);
    let end = SERVICE_STORAGE_BASE + SERVICE_PRIVATE_BYTES + MAX_TMPFS_MIB * TMPFS_BYTES_PER_MIB;
    assert!(end <= 2usize << 30 && end + TMPFS_BYTES_PER_MIB > 2usize << 30);
}

#[test]
fn mounted_inodes_are_independent_of_open_description_indices() {
    let files = tmpfs_file_count(Some("131072"), None);
    let dirs = launch_config::ResourceBudget::parse(Some("65536"));
    assert_eq!(tmpfs_directory_count(files, dirs), 65536);
    assert_eq!(metadata_units(Some("131072"), None, dirs), files);
    assert_eq!(tmpfs_file_count(None, Some("16")), 2048.min(AUTO_METADATA_UNITS));
    assert_eq!(tmpfs_file_count(Some("32"), Some("16")), 32);
}

// Preserve the original stack headroom for descriptor tables and nested calls.
const fn service_stack_bytes(base: usize, buffers: usize) -> usize {
    const INCLUDED_BYTES: usize = 256 * 1024;
    base + buffers.saturating_sub(INCLUDED_BYTES).next_multiple_of(1 << 20)
}

#[test]
fn service_stack_scales_with_parked_requests_and_pipe_cursors() {
    let base = 2 << 20;
    assert_eq!(service_stack_bytes(base, socket_buffer_bytes(128, 0, 2048)), base);
    assert_eq!(service_stack_bytes(base, socket_buffer_bytes(127, 1, 2048)), 3 << 20);
    assert_eq!(service_stack_bytes(base, socket_buffer_bytes(140, 16, 2048)), 3 << 20);
}

#[test]
fn metadata_stack_grows_with_the_mount_file_budget() {
    for (count, mib) in [(32, 1), (192, 1), (193, 2), (384, 2), (385, 4), (768, 4), (1024, 8), (1536, 8), (1537, 16), (2048, 16)] {
        assert_eq!(metadata_stack_bytes(count), mib << 20);
    }
}
const _: () = assert!(!LAUNCH.has_fork_pool() || PRIVATE_ETHERNET && LAUNCH.container && CORE_THREADS == 1);
pub const FORK_VM_COUNT: usize = if CORE_THREADS == 1 {
    SERVICE_FORK_VMS + APPLICATION_CHILDREN
} else if LAUNCH.application_fork_vms != 0 {
    LAUNCH.application_fork_vms
} else {
    // Default to one child per execution context. Diagnostic builds also
    // need a record for each child in their single report page.
    let available = 4096 - REPORT_FORK_VMS - EXIT_BYTES - CORE_CALL_BYTES - 24;
    let records = available / (FORK_VM_REPORT_SIZE + FORK_VM_CALL_BYTES + ALLOCATION_FAILURE_BYTES);
    if DIAGNOSTIC && records < CORE_THREADS { records } else { CORE_THREADS }
};
// The monitor schedules global VM indices. A service sees only the local
// indices in its own bank and can reuse the same layout as another service.
pub const MAX_FORK_VMS_PER_BANK: usize = if LAUNCH.has_fork_pool() {
    maximum(&[APPLICATION_CHILDREN, PEER_CHILDREN, UPSTREAM_CHILDREN, COMPANION_CHILDREN])
} else { FORK_VM_COUNT };
// Extra thread contexts for forked primary processes follow the dedicated
// primary and exec endpoints. Worker leaders come after every bank's helpers.
pub const APPLICATION_HELPERS: usize = if APPLICATION_CHILDREN == 0 { 0 } else {
    // Each helper needs one request and one reply page. Reserve explicit
    // file and stream grants before sizing the pool shared by all children.
    let reserved = EXEC_ENDPOINTS + MAX_FORK_VMS_PER_BANK;
    let capacity = helper_capacity(2).saturating_sub(reserved);
    // Leave one connection per child on each private link when neither
    // budget was specified. Explicit requests take precedence.
    let connections = fork_connections(APPLICATION_CHILDREN, REGION_PAGES, capacity);
    let available = helper_capacity(connections).saturating_sub(reserved);
    fork_helpers(LAUNCH.application_fork_threads, APPLICATION_THREADS, APPLICATION_CHILDREN, available, capacity)
};

// The minimum stream layout is already reserved. If capacity is tight,
// give each link and the helper pool an equal share of the remaining
// page pairs, with any remainder available to helpers.
const fn fork_connections(children: usize, links: usize, capacity: usize) -> usize {
    let share = capacity.checked_div(links.saturating_add(1)).expect("at least one pool");
    let limit = share.saturating_add(2);
    let desired = maximum(&[children, 2]);
    if desired < limit { desired } else { limit }
}

#[test]
fn default_stream_reservations_leave_room_for_fork_threads() {
    assert_eq!(fork_connections(24, 2, 174), 24);
    assert_eq!(fork_connections(100, 2, 98), 34);
    assert_eq!(fork_connections(100, 2, 1), 2);
    assert_eq!(fork_connections(1, 1, 0), 2);
}

const fn fork_helpers(
    requested: launch_config::ResourceBudget,
    threads: usize,
    children: usize,
    available: usize,
    capacity: usize,
) -> usize {
    let desired = children.saturating_mul(threads.saturating_sub(1));
    let default = if desired < available { desired } else { available };
    requested.resolve(default, capacity)
}

const fn helper_capacity(default_connections: usize) -> usize {
    let pins = LAUNCH.shared_file_pages.resolve(0, usize::MAX).div_ceil(PINS_PER_PAGE);
    let extra = LAUNCH.extra_stream_connections.resolve(default_connections, usize::MAX);
    let streams = (REGION_PAGES * 2).saturating_mul(FIXED_ENDPOINT_PAGES.saturating_add(extra));
    let pairs = ((STREAM_LIMIT - SOCKET_BASE) / 4096).saturating_sub(pins.saturating_add(streams)) / 2;
    if pairs < SOCKET_BELL_CAPACITY { pairs } else { SOCKET_BELL_CAPACITY }
}

#[test]
fn explicit_zero_disables_inherited_thread_contexts() {
    use launch_config::ResourceBudget;
    for (input, expected) in [(None, 141), (Some(""), 141), (Some("0"), 0), (Some("150"), 150)] {
        let requested = ResourceBudget::parse_allow_zero(input);
        assert_eq!(fork_helpers(requested, 48, 3, 145, 160), expected);
    }
    assert_eq!(fork_helpers(ResourceBudget::parse(None), 48, 24, 130, 174), 130);
    assert_eq!(fork_helpers(ResourceBudget::parse(None), 1, 24, 130, 174), 0);
}

pub const APPLICATION_HELPER_BASE: usize = EXEC_ENDPOINTS;
const FORK_VM_BASE: usize = if LAUNCH.has_fork_pool() {
    maximum(&[EXEC_ENDPOINTS + APPLICATION_HELPERS, PEER_THREAD_CAPACITY,
        if UPSTREAM_CHILDREN > 0 { UPSTREAM_ENDPOINTS } else { 0 },
        if COMPANION_CHILDREN > 0 { COMPANION_ENDPOINTS } else { 0 }])
} else { EXEC_ENDPOINTS + CORE_THREADS - 1 };
pub const fn fork_vm_bank(fork_vm: usize) -> Option<usize> {
    if !LAUNCH.has_fork_pool() || is_application_fork_vm(fork_vm) || fork_vm < PEER_CHILDREN { return None; }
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
pub const fn fork_vm_table(local: usize) -> usize { if local == 0 { 1 } else if LAUNCH.has_fork_pool() { BASE_THREAD_CAPACITY + local } else { local + 3 } }
const fn endpoints(threads: usize, children: usize) -> usize {
    if children == 0 { threads } else { fork_vm_endpoint_index(children) }
}
// Workers lease helpers from the same pool as the other prefork
// processes. No helper endpoint is tied to a worker's ordinal.
const BASE_ENDPOINTS: usize = fork_vm_endpoint_index(MAX_FORK_VMS_PER_BANK);
const RESERVED_HELPERS: usize = if LAUNCH.has_fork_pool() { PEER_THREAD_CAPACITY - 1 }
    else if FORK_VM_COUNT == 0 { 0 } else { EXEC_THREADS - 1 + CORE_THREADS - 1 };
const BASE_HELPERS: usize = RESERVED_HELPERS + if CORE_THREADS > 1 { BASE_THREAD_CAPACITY - 1 } else { 0 };
pub const THREAD_POOL_LIMIT: usize = LAUNCH.linux_thread_pool.resolve(BASE_HELPERS, THREAD_CONTEXT_LIMIT - 1);
const _: () = assert!(THREAD_POOL_LIMIT <= BASE_HELPERS || CORE_THREADS > 1);
const _: () = assert!(MAX_THREAD_CONTEXTS <= THREAD_CONTEXT_LIMIT);
// Execution capacity is independent of the maximum number of live threads.
pub const FORK_VM_VCPU_COUNT: usize = LAUNCH.linux_fork_vm_vcpus.resolve(1, MAX_THREAD_CONTEXTS);
const _: () = assert!(FORK_VM_VCPU_COUNT == 1 || FORK_VM_COUNT != 0);
pub const APPLICATION_ENDPOINTS: usize = if LAUNCH.has_fork_pool() { endpoints(EXEC_ENDPOINTS, APPLICATION_CHILDREN) } else { BASE_ENDPOINTS + THREAD_POOL_LIMIT.saturating_sub(RESERVED_HELPERS) };
pub const PEER_ENDPOINTS: usize = endpoints(PEER_THREAD_CAPACITY, PEER_CHILDREN);
// Manager and monitor must assign identical handles for any launch plan.
// The original namespaces end at 44. Reserve a device and up to three
// system banks (initial process, exec and fork), then the requested banks.
pub const DEVICE_HANDLE: usize = 45;
const BASE_BANKS: usize = 3 + PRIVATE_ETHERNET as usize;
const BANK_CAPACITY: usize = BASE_BANKS + ADDITIONAL_PROCESSES + FORK_VM_COUNT;
// Scheduling and namespace operations use the low HANDLE_BITS of the
// CPUID leaf. Keep endpoint handles outside that range.
pub const FORK_VM_SCHEDULE: usize = DEVICE_HANDLE + 1 + BANK_CAPACITY;
pub const ADDITIONAL_SCHEDULE: usize = FORK_VM_SCHEDULE + 2 * FORK_VM_COUNT;
// Each additional process has a service, each with a schedule and namespace.
pub const RPC_ENDPOINT_BASE: usize = ADDITIONAL_SCHEDULE + 4 * ADDITIONAL_PROCESSES;
pub const PEER_RPC_ENDPOINT_HANDLE: usize = RPC_ENDPOINT_BASE + APPLICATION_ENDPOINTS;
pub const EXTRA_REPLIES: usize = PEER_RPC_ENDPOINT_HANDLE + PEER_ENDPOINTS + ADDITIONAL_ENDPOINTS;
// FIND_RPC_ENDPOINT returns a 24-bit binding handle.
const _: () = assert!(RPC_ENDPOINT_BASE <= crate::resource_manager_calls::HANDLE_MASK as usize + 1 && REPLY_END <= 1 << 24);
// The first four replies already have handles 16..20.
pub const REPLY_END: usize = EXTRA_REPLIES + APPLICATION_ENDPOINTS + PEER_ENDPOINTS + ADDITIONAL_ENDPOINTS - 4;
pub const SOCKET_ENDPOINTS: usize = maximum(&[APPLICATION_ENDPOINTS, PEER_ENDPOINTS, endpoints(UPSTREAM_ENDPOINTS, UPSTREAM_CHILDREN), endpoints(COMPANION_ENDPOINTS, COMPANION_CHILDREN)]);
const SOCKET_BELL_CAPACITY: usize = 256 - SOCKET_BELL_BASE as usize;
const _: () = assert!(SOCKET_ENDPOINTS <= SOCKET_BELL_CAPACITY);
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
        endpoints[i] = if LAUNCH.has_fork_pool() { i + 1 }
            else if helper_index >= RESERVED_HELPERS { BASE_ENDPOINTS + helper_index - RESERVED_HELPERS }
            else if helper_index < EXEC_THREADS - 1 { exec_thread_endpoint_index(helper_index + 1) }
            else { core_thread_endpoint_index(helper_index - (EXEC_THREADS - 1) + 1) };
        i += 1;
    }
    endpoints
};
// Each additional destination owns a distinct bank, even when it uses
// the same local thread slots as another process.
pub const UPSTREAM_SERVICE: bool = matches!(LAUNCH.upstream_image_files, Some(path) if !path.is_empty());
const fn thread_budget(value: launch_config::ResourceBudget) -> usize {
    value.resolve(BASE_THREAD_CAPACITY, THREAD_CONTEXT_LIMIT)
}
pub const UPSTREAM_ENDPOINTS: usize = if UPSTREAM_SERVICE {
    pool_budget(LAUNCH.upstream_threads, UPSTREAM_CHILDREN)
} else { 0 };
pub const PAIR_COPY: bool = LAUNCH.private_pair_copy;
const _: () = assert!(!PAIR_COPY || UPSTREAM_SERVICE);
pub const LOOPBACK_SERVICE: bool = matches!(LAUNCH.loopback_image_files, Some(path) if !path.is_empty());
const _: () = assert!(!LOOPBACK_SERVICE || UPSTREAM_SERVICE && !PAIR_COPY);
pub const COMPANION_SERVICE: bool = PAIR_COPY || LOOPBACK_SERVICE;
// Firmware allocates guest RAM leaf tables for each admitted VM. The
// two file alias views still reserve static leaf tables per page pool.
pub const RUNTIME_EXTRA_PAIRS: usize = if PRIVATE_ETHERNET && !LAUNCH.container {
    let memory_mib = budget(LAUNCH.process_memory_mib, 128, 2048);
    let leaf_pages = LAUNCH.runtime_ept_leaf_mib.resolve(64, usize::MAX / 256) * 256;
    leaf_pages / (2 * memory_mib.div_ceil(2))
} else { 0 };
pub const ADDITIONAL_PROCESSES: usize = UPSTREAM_SERVICE as usize + COMPANION_SERVICE as usize + RUNTIME_EXTRA_PAIRS;
pub const COMPANION_ENDPOINTS: usize = if LOOPBACK_SERVICE {
    pool_budget(LAUNCH.loopback_threads, COMPANION_CHILDREN)
} else if PAIR_COPY { APPLICATION_THREADS } else { 0 };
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
const BUDGETS: &[(usize, usize)] = if RUNTIME_EXTRA_PAIRS != 0 { &[(1, 0); RUNTIME_EXTRA_PAIRS] }
    else if COMPANION_SERVICE { &[(UPSTREAM_ENDPOINTS, UPSTREAM_CHILDREN), (COMPANION_ENDPOINTS, COMPANION_CHILDREN)] }
    else if UPSTREAM_SERVICE { &[(UPSTREAM_ENDPOINTS, UPSTREAM_CHILDREN)] } else { &[] };
pub const PROCESS_LAYOUTS: [ProcessLayout; ADDITIONAL_PROCESSES] =
    process_layout(UPSTREAM_RPC_ENDPOINT_BASE, BUDGETS);
pub const ADDITIONAL_ENDPOINTS: usize = match PROCESS_LAYOUTS.last() {
    Some(last) => last.endpoint_index - UPSTREAM_RPC_ENDPOINT_BASE + last.endpoints(),
    None => 0,
};
const _: () = assert!(!UPSTREAM_SERVICE || PRIVATE_ETHERNET && LAUNCH.container && FORK_VM_VCPU_COUNT == 1);
pub const RPC_ENDPOINT_COUNT: usize = 6 + 2 * SOCKET_ENDPOINTS;
pub const fn exec_thread_endpoint_index(thread_index: usize) -> usize {
    assert!(thread_index < EXEC_THREADS);
    if thread_index == 0 { if LAUNCH.container { BASE_THREAD_CAPACITY } else { RESERVED_EXEC_ENDPOINT } } else if EXEC_THREADS == 2 { 1 } else { BASE_THREAD_CAPACITY + thread_index - 1 }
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
pub const DIAGNOSTIC: bool = LAUNCH.linux_diagnostic;
const _: () = assert!(!DIAGNOSTIC || REPORT_BYTES <= 4096, "worker diagnostics exceed the report page");
pub const RANDOM_WORD_LEAF: u32 = 0x4000_8400;
pub const RETIRE_LEAF: u32 = 0x4000_8300;
pub const WRITER_RETIRE_HANDLE: u32 = 1;
pub const CONTENTION_READER_SIGNAL: u32 = 2;
// This handle is free in the container-launch profile; the contention recipe
// uses it independently. Only the manager can install its target.
pub const LISTENER_READY_SIGNAL: u32 = 2;
pub const EXEC_AFTER_LISTEN: bool = LAUNCH.container_exec_after_listen;
pub const SOCKET_BELL_BASE: u32 = 4;
pub const DOORBELL_LEAF: u32 = 0x40006402;
pub const IDLE_UNTIL_TICK_LEAF: u32 = 0x4000_6403;
pub const WAIT_FOR_REQUEST_LEAF: u32 = 0x4000_6404;
pub const REGION_PAGES: usize = PRIVATE_ETHERNET as usize
    + (UPSTREAM_SERVICE && !PAIR_COPY) as usize + LOOPBACK_SERVICE as usize;
// Each service observes one monitor-owned
// reference count per frame, independent of the RPC payload size.
const fn default_file_pages(mounts: [usize; 3], window: usize, capacity: usize) -> usize {
    // A private snapshot needs space for both the original and its copy.
    // Every service uses the same RPC layout, including those without a mount.
    let mut pages = 0;
    let mut remaining = mounts.as_slice();
    while let [size, rest @ ..] = remaining {
        let half = *size / 2;
        if half != 0 && (pages == 0 || half < pages) {
            pages = half;
        }
        remaining = rest;
    }
    if pages > window { pages = window; }
    if pages > capacity { pages = capacity; }
    pages
}

const fn mount_pages(mib: Option<&str>) -> usize {
    // The final stack size depends on this layout. Check the tighter mount bound separately.
    budget(mib, 0, (2usize << 30) / TMPFS_BYTES_PER_MIB).checked_mul(1024 * 1024 / 4096).expect("tmpfs page count overflow")
}

// One x86-64 leaf table covers the gap below the executable.
pub const DEFAULT_SHARED_MEMORY_PAGES: usize = 4096 / size_of::<u64>();
// Reserve the minimum stream layout before assigning pages to counters.
const FILE_REF_CAPACITY: usize = (STREAM_LIMIT.saturating_sub(FILE_PIN_BASE) / 4096)
    .saturating_sub(REGION_PAGES * 2 * (FIXED_ENDPOINT_PAGES + 2)) * PINS_PER_PAGE;
pub const FILE_PAGES: usize = LAUNCH.shared_file_pages.resolve(
    default_file_pages(
        [
            mount_pages(LAUNCH.workload_tmpfs_mib),
            mount_pages(LAUNCH.peer_tmpfs_mib),
            mount_pages(LAUNCH.loopback_tmpfs_mib),
        ],
        LAUNCH.shared_memory_pages.resolve(DEFAULT_SHARED_MEMORY_PAGES, usize::MAX),
        FILE_REF_CAPACITY,
    ),
    FILE_REF_CAPACITY,
);

#[test]
fn file_mapping_budget_leaves_room_for_the_source_and_fits_the_control_pages() {
    assert_eq!(default_file_pages([0; 3], 512, 1000), 0);
    assert_eq!(default_file_pages([0, 256, 4096], 512, 1000), 128);
    assert_eq!(default_file_pages([4096, 0, 0], 512, 1000), 512);
    assert_eq!(default_file_pages([0, 0, 4096], 512, 300), 300);
}

pub const PINS_PER_PAGE: usize = 4096 / size_of::<u32>();
pub const FILE_PIN_BASE: usize = SOCKET_BASE + 2 * SOCKET_ENDPOINTS * 4096;
pub const FILE_PIN_PAGES: usize = FILE_PAGES.div_ceil(PINS_PER_PAGE);
pub const STREAM_BASE: usize = FILE_PIN_BASE + FILE_PIN_PAGES * 4096;
// Each grant has two endpoints. Each endpoint needs a control page
// and one data page per connection, including the initial connection.
// Keep the guard immediately below the service storage at 4 MiB unmapped.
const STREAM_LIMIT: usize = 0x400000 - 4096;
const FIXED_ENDPOINT_PAGES: usize = 2;
const fn extra_stream_capacity(base: usize, grants: usize) -> usize {
    let pages = STREAM_LIMIT.saturating_sub(base) / 4096;
    let pairs = if grants == 0 { 1 } else { grants };
    (pages / 2 / pairs).saturating_sub(FIXED_ENDPOINT_PAGES)
}
// Each private connection needs one descriptor and a page in each direction.
// Without peer grants the service only needs its local TCP plumbing.
const fn default_extra_streams(descriptors: usize, grants: usize, capacity: usize) -> usize {
    if grants == 0 { return 2; }
    let extra = descriptors.saturating_sub(1);
    if extra < capacity { extra } else { capacity }
}
pub const EXTRA_STREAM_CONNECTIONS: usize = {
    let capacity = extra_stream_capacity(STREAM_BASE, REGION_PAGES);
    LAUNCH.extra_stream_connections.resolve(
        default_extra_streams(EVENT_DESCRIPTORS, REGION_PAGES, capacity), capacity,
    )
};
const _: () = assert!(EXTRA_STREAM_CONNECTIONS >= 2);
pub const STREAM_ENDPOINT_PAGES: usize = FIXED_ENDPOINT_PAGES + EXTRA_STREAM_CONNECTIONS;
pub const STREAM_PAGES: usize = REGION_PAGES * 2 * STREAM_ENDPOINT_PAGES;
const _: () = assert!(STREAM_BASE + STREAM_PAGES * 4096 <= STREAM_LIMIT);

#[test]
fn stream_capacity_counts_both_directions_and_all_grants() {
    for grants in 1..=3 {
        let base = STREAM_LIMIT - (26 * 2 * grants) * 4096;
        assert_eq!(extra_stream_capacity(base, grants), 24);
        assert_eq!(extra_stream_capacity(base + 4096, grants), 23);
    }
    assert_eq!(extra_stream_capacity(STREAM_LIMIT, 1), 0);
    assert_eq!(default_extra_streams(96, 3, 24), 24);
    assert_eq!(default_extra_streams(96, 1, 200), 95);
    assert_eq!(default_extra_streams(16, 1, 200), 15);
}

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
const CONTROL_RESERVE: usize = 12 + 4 * RIGHTS_LIMIT + 2;
// The RPC page layout checks that the selected payload and metadata fit together.
pub const LOCAL_SOCKET_BYTES: usize = LAUNCH.local_socket_bytes.resolve(256, 4096 - 32 - CONTROL_RESERVE);
pub const SOCKET_PAYLOAD: usize = maximum(&[1024, (LOCAL_SOCKET_BYTES + CONTROL_RESERVE).next_multiple_of(8)]);
pub const RPC_FRAME_BYTES: usize = maximum(&[MAX_FRAME, 32 + SOCKET_PAYLOAD]);
pub const REQUEST_BYTES: usize = PREFIX_START + PREFIX_BYTES;
pub const RESPONSE_BYTES: usize = TOKEN_BYTES + PREFIX_BYTES;
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DomainKind {
    ResourceManager,
    Service,
    NicDriver,
    Process(LaunchGrants),
}

/// The monitor and manager resolve domain kinds and RPC ownership from one schedule.
#[derive(Clone, Copy)]
pub enum BaseVm {
    Service(usize),
    Process(LaunchGrants),
    NicDriver,
}

impl BaseVm {
    pub const fn domain_kind(self) -> DomainKind {
        match self {
            Self::Service(_) => DomainKind::Service,
            Self::Process(grant) => DomainKind::Process(grant),
            Self::NicDriver => DomainKind::NicDriver,
        }
    }
}

pub const BASE_VMS: [BaseVm; 5] = [
    if EXEC_CHILD {
        BaseVm::Process(LaunchGrants::EXEC_GROUP)
    } else if LAUNCH.auxiliary.has_storage_pair() {
        BaseVm::Process(LaunchGrants::RESERVED_EXEC)
    } else {
        BaseVm::Process(LaunchGrants::RESPONSE)
    },
    BaseVm::Service(0),
    if PRIVATE_ETHERNET {
        BaseVm::Process(LaunchGrants::SHARED_POOL)
    } else {
        BaseVm::NicDriver
    },
    if PRIVATE_ETHERNET {
        BaseVm::Service(SOCKET_ENDPOINTS)
    } else {
        BaseVm::Process(match LAUNCH.auxiliary {
            launch_config::AuxiliaryGrant::None => LaunchGrants::AUXILIARY_RESPONSE,
            launch_config::AuxiliaryGrant::StoragePair { .. } => LaunchGrants::single(AUXILIARY_ENDPOINT),
            launch_config::AuxiliaryGrant::StreamWriter { .. } => LaunchGrants::stream_writer(),
            launch_config::AuxiliaryGrant::ForkGroup { .. } => LaunchGrants::FORK_GROUP,
        })
    },
    BaseVm::Process(LaunchGrants::APPLICATION),
];

/// Resources assigned to an image. Pooled helpers have separate reply
/// grants, so the image's thread and reply counts can differ.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ImageBudget {
    pub layout_index: Option<usize>,
    pub threads: usize,
    pub can_exec: bool,
    replies: usize,
}

impl ImageBudget {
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
pub struct LaunchGrants {
    pub image: Option<ImageBudget>,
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
pub const EXEC_GENERATION: u32 = 1 << 31;
pub const EXEC_CHILD: bool = LAUNCH.launch_exec;
// All exec threads share one scheduling grant. Larger groups get separate
// service request channels after the original four endpoints.
pub const EXEC_THREADS: usize = LAUNCH.linux_exec_threads;
const _: () = assert!(EXEC_THREADS == 1 || EXEC_CHILD);
const _: () = assert!(!EXEC_CHILD || LAUNCH.auxiliary.has_fork_group() || LAUNCH.container);
const _: () = assert!(!LAUNCH.container || EXEC_CHILD && EXEC_THREADS == 1 && CORE_THREADS == 1);
// A storage pair owns both auxiliary endpoints. Its retirement hooks
// are available only to diagnostic builds.
const _: () = assert!(!LAUNCH.auxiliary.has_storage_pair()
    || LAUNCH.linux_diagnostic && !EXEC_CHILD && !PRIVATE_ETHERNET);
const _: () = assert!(!PRIVATE_ETHERNET || matches!(LAUNCH.auxiliary, launch_config::AuxiliaryGrant::None));
impl DomainKind {
    pub const fn fork_vm_index(self) -> Option<usize> {
        match self {
            Self::Process(grants) => grants.fork_vm,
            Self::ResourceManager | Self::Service | Self::NicDriver => None,
        }
    }

    pub const fn image_budget(self) -> Option<ImageBudget> {
        match self {
            Self::Process(grants) => grants.image,
            Self::ResourceManager | Self::Service | Self::NicDriver => None,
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

    pub const fn uses_guest_kernel(self) -> bool {
        self.application_endpoint_index().is_some()
    }

    pub const fn stream_writer_endpoint(self) -> Option<usize> {
        match self {
            Self::Process(grants) if grants.closes_stream => grants.application_endpoint_index(),
            Self::ResourceManager | Self::Service | Self::NicDriver | Self::Process(_) => None,
        }
    }
}

impl LaunchGrants {
    /// A reserved process must be unique within the caller’s container.
    pub fn unique_vm(self, domain_kinds: &[DomainKind], belongs: impl Fn(usize) -> bool) -> Option<usize> {
        let mut owners = domain_kinds.iter().enumerate()
            .filter_map(|(vm, kind)| (*kind == DomainKind::Process(self) && belongs(vm)).then_some(vm));
        let vm = owners.next()?;
        owners.next().is_none().then_some(vm)
    }

    // Native processes publish directly to their granted RPC page.
    pub const RESPONSE: Self = Self { replies: ReplyGrant::Response, ..Self::single(0) };
    pub const AUXILIARY_RESPONSE: Self = Self { replies: ReplyGrant::AuxiliaryResponse, ..Self::single(0) };

    pub const APPLICATION: Self = Self {
        replies: ReplyGrant::PerVcpu,
        contexts: APPLICATION_THREADS,
        can_exec: LAUNCH.container || LAUNCH.auxiliary.has_fork_group(),
        private_low_image: LAUNCH.container,
        ..Self::single(0)
    };

    pub const FORK_GROUP: Self = Self {
        replies: ReplyGrant::ThreadGroup {
            leader: core_thread_endpoint_index(0),
            helpers: if CORE_THREADS > 1 { core_thread_endpoint_index(1) } else { 0 },
        },
        contexts: CORE_THREADS,
        can_exec: LAUNCH.auxiliary.has_fork_group(),
        ..Self::single(0)
    };

    pub const EXEC_GROUP: Self = Self {
        replies: ReplyGrant::ThreadGroup {
            leader: exec_thread_endpoint_index(0),
            helpers: if EXEC_THREADS > 1 { exec_thread_endpoint_index(1) } else { 0 },
        },
        contexts: EXEC_THREADS,
        can_exec: LAUNCH.auxiliary.has_fork_group() || LAUNCH.container,
        private_low_image: LAUNCH.container,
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

    pub const fn from_image(image: ImageBudget) -> Self {
        Self {
            image: Some(image),
            replies: ReplyGrant::LeaderRange(image.replies),
            contexts: image.threads,
            can_exec: image.can_exec,
            private_low_image: LAUNCH.container,
            ..Self::single(0)
        }
    }

    pub const fn for_fork_vm(index: usize) -> Self {
        Self {
            fork_vm: Some(index),
            contexts: MAX_THREAD_CONTEXTS,
            can_exec: LAUNCH.auxiliary.has_fork_group() || LAUNCH.has_fork_pool(),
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

    fn accepts_reply(self, endpoint: usize, vcpu: usize, domain_kinds: &[DomainKind]) -> bool {
        match self.replies {
            ReplyGrant::Response | ReplyGrant::AuxiliaryResponse => false,
            ReplyGrant::PerVcpu => vcpu < application_endpoint_capacity(domain_kinds)
                && endpoint == application_thread_endpoint_index(vcpu),
            ReplyGrant::LeaderRange(count) => vcpu == 0 && endpoint < count,
            ReplyGrant::ThreadGroup { leader, helpers } => endpoint == leader ||
                endpoint.checked_sub(helpers).is_some_and(|offset| offset < self.contexts.saturating_sub(1)),
            ReplyGrant::Single(index) => endpoint == index,
        }
    }
}

pub fn application_endpoint_capacity(roles: &[DomainKind]) -> usize {
    if EXEC_THREADS == 2 && roles.contains(&DomainKind::Process(LaunchGrants::EXEC_GROUP)) { return 1; }
    if APPLICATION_THREADS > BASE_THREAD_CAPACITY && roles.contains(&DomainKind::Process(LaunchGrants::EXEC_GROUP))
        && roles.iter().filter_map(|role| role.application_endpoint_index()).all(|i| i == 0 || i >= BASE_THREAD_CAPACITY) {
        return APPLICATION_THREADS;
    }
    roles.iter().filter_map(|role| role.application_endpoint_index())
        .filter(|endpoint_index| *endpoint_index != 0).min().unwrap_or(BASE_THREAD_CAPACITY)
}

#[test]
fn thread_groups_route_exactly_the_configured_replies() {
    for endpoint in (0..SOCKET_ENDPOINTS).chain([usize::MAX]) {
        let exec = DomainKind::Process(LaunchGrants::EXEC_GROUP);
        let fork = DomainKind::Process(LaunchGrants::FORK_GROUP);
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
        ImageBudget::from_layout(image, &layouts).is_some_and(|grant|
            LaunchGrants::from_image(grant).accepts_reply(endpoint, vcpu, &[]))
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
        (LaunchGrants::RESPONSE, RpcDirection::Response),
        (LaunchGrants::AUXILIARY_RESPONSE, RpcDirection::AuxiliaryResponse),
    ] {
        let process = DomainKind::Process(grant);
        assert!(!process.uses_guest_kernel());
        assert!(!process.accepts_reply(0, 0, &[process]));
        for direction in RpcDirection::ALL {
            assert_eq!(direction.guest_writer() == Some(process), direction.index() == response.index());
        }
    }
}

#[test]
fn stream_close_authority_is_independent_of_endpoint_number() {
    use DomainKind::Process;
    let writer = Process(LaunchGrants::stream_writer());
    let client = Process(LaunchGrants::single(AUXILIARY_ENDPOINT));
    assert_eq!(writer.application_endpoint_index(), client.application_endpoint_index());
    assert_eq!(writer.stream_writer_endpoint(), Some(AUXILIARY_ENDPOINT));
    assert_eq!(client.stream_writer_endpoint(), None);
    for domain_kind in [DomainKind::ResourceManager, DomainKind::NicDriver,
        DomainKind::Service, DomainKind::Process(LaunchGrants::RESPONSE), DomainKind::Process(LaunchGrants::AUXILIARY_RESPONSE)] {
        assert!(!domain_kind.uses_guest_kernel());
        assert_eq!(domain_kind.application_endpoint_index(), None);
        assert!(!domain_kind.accepts_reply(AUXILIARY_ENDPOINT, 0, &[domain_kind]));
        assert_eq!(domain_kind.stream_writer_endpoint(), None);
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
    assert!(SOCKET_BASE >= DMA_BASE + DMA_BYTES);
}

#[test]
fn application_socket_grant_excludes_sibling_endpoints() {
    assert_eq!(application_endpoint_capacity(&[DomainKind::Process(LaunchGrants::RESPONSE), DomainKind::Process(LaunchGrants::APPLICATION)]), BASE_THREAD_CAPACITY);
    assert_eq!(application_endpoint_capacity(&[DomainKind::Process(LaunchGrants::stream_writer()), DomainKind::Process(LaunchGrants::APPLICATION)]), BASE_THREAD_CAPACITY - 1);
    assert_eq!(application_endpoint_capacity(&[DomainKind::Process(LaunchGrants::single(AUXILIARY_ENDPOINT)), DomainKind::Process(LaunchGrants::APPLICATION), DomainKind::Process(LaunchGrants::RESERVED_EXEC)]), 2);
}

#[test]
fn process_fork_ranges_have_independent_owners_and_local_endpoints() {
    if !LAUNCH.has_fork_pool() { return; }
    let mut next = PEER_CHILDREN;
    for (index, layout) in PROCESS_LAYOUTS.iter().enumerate() {
        assert_eq!(layout.first_fork_vm, next);
        for local in 0..layout.fork_vms {
            assert_eq!(fork_vm_bank(next), Some(index));
            assert!(!is_application_fork_vm(next));
            assert_eq!(local_fork_vm(next), local);
            assert!(fork_vm_endpoint_index(local) < layout.endpoints());
            next += 1;
        }
    }
    if PAIR_COPY {
        let replica = PROCESS_LAYOUTS.last().unwrap();
        assert_eq!(replica.fork_vms, APPLICATION_CHILDREN);
        assert_eq!(replica.threads, APPLICATION_THREADS);
    }
    for local in 0..APPLICATION_CHILDREN {
        assert!(is_application_fork_vm(next));
        assert_eq!(local_fork_vm(next), local);
        next += 1;
    }
    assert_eq!(next, FORK_VM_COUNT);
}

#[test]
fn exec_thread_endpoint_bank_fit_the_image_and_do_not_overlap_other_processes() {
    let mut used = [false; SOCKET_ENDPOINTS];
    let main = application_endpoint_capacity(&[DomainKind::Process(LaunchGrants::EXEC_GROUP), DomainKind::Process(LaunchGrants::APPLICATION), DomainKind::Process(LaunchGrants::FORK_GROUP)]);
    used[..main].fill(true);
    used[DomainKind::Process(LaunchGrants::FORK_GROUP).application_endpoint_index().unwrap()] = true;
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
            assert_eq!(DomainKind::Process(LaunchGrants::for_fork_vm(fork_vm)).accepts_reply(endpoint_index, 0, &[]), endpoint_index == fork_vm_endpoint);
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
            Self::Rx | Self::Tx | Self::Request | Self::Response
                | Self::AuxiliaryRequest | Self::AuxiliaryResponse => BASE + self.index() * 4096,
        }
    }
    pub const fn index(self) -> usize {
        match self {
            Self::SocketReturn => Self::SocketCall as usize + SOCKET_ENDPOINTS,
            Self::Rx | Self::Tx | Self::Request | Self::Response
                | Self::AuxiliaryRequest | Self::AuxiliaryResponse | Self::SocketCall => self as usize,
        }
    }
    pub const fn pages(self) -> usize {
        match self {
            Self::SocketCall | Self::SocketReturn => SOCKET_ENDPOINTS,
            Self::Rx | Self::Tx | Self::Request | Self::Response
                | Self::AuxiliaryRequest | Self::AuxiliaryResponse => 1,
        }
    }
    // Socket requests are copied by the monitor. No guest owns the call page.
    pub const fn guest_writer(self) -> Option<DomainKind> {
        Some(match self {
            Self::Rx => DomainKind::NicDriver,
            Self::Tx | Self::Request | Self::AuxiliaryRequest => DomainKind::Service,
            Self::Response => DomainKind::Process(LaunchGrants::RESPONSE),
            Self::AuxiliaryResponse => DomainKind::Process(LaunchGrants::AUXILIARY_RESPONSE),
            Self::SocketCall => return None,
            Self::SocketReturn => DomainKind::Service,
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
/// Linux SCM_MAX_FD, per sendmsg.
pub const RIGHTS_LIMIT: usize = 253;

#[test]
fn reserved_process_lookup_requires_one_matching_grant_in_any_position() {
    use DomainKind::{Process, Service};
    let grant = LaunchGrants::EXEC_GROUP;
    let exec = Process(grant);
    let domain_kinds = [exec, Service, exec];
    assert_eq!(grant.unique_vm(&domain_kinds, |vm| vm == 2), Some(2));
    assert_eq!(grant.unique_vm(&domain_kinds, |vm| vm == 0), Some(0));
    assert_eq!(grant.unique_vm(&domain_kinds, |vm| vm == 1), None);
    assert_eq!(grant.unique_vm(&[Service, exec], |_| true), Some(1));
    assert_eq!(grant.unique_vm(&[exec, Service], |_| true), Some(0));
    assert_eq!(grant.unique_vm(&[Service], |_| true), None);
    assert_eq!(grant.unique_vm(&[exec, Service, exec], |_| true), None);
}
