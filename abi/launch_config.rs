// SPDX-License-Identifier: GPL-2.0-only
//! One build input boundary for the linker, monitor and guest binaries.
//! Keep optional text for paths, lists and sizes with consumer-specific limits.
//! Decode flags and fork counts once so all consumers agree on grants.
#![forbid(unsafe_code)]

pub const BASE_THREAD_CAPACITY: usize = 4;

// The monitor checks this ceiling against the TSS and selector layout.
// RpcEndpoint numbers are independent of the local thread context index.
pub const THREAD_CONTEXT_LIMIT: usize = 61;

const fn enabled(value: Option<&str>) -> bool {
    matches!(value, Some(text) if matches!(text.as_bytes(), b"1"))
}

const FORK_VM_CAPACITY: usize = u8::MAX as usize - BASE_THREAD_CAPACITY;
const fn child_budget(value: Option<&str>) -> usize {
    match value {
        Some(s) if matches!(s.as_bytes(), b"0") => 0,
        value => budget(value, 0, FORK_VM_CAPACITY),
    }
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

pub struct LaunchConfig {
    pub container: bool,
    pub application_fork_vms: usize,
    pub application_fork_threads: Option<&'static str>,
    pub application_memory_mib: Option<&'static str>,
    pub application_threads: usize,
    pub check_guest_tables: bool,
    pub container_exec_after_listen: bool,
    pub container_runtime_dir: Option<&'static str>,
    pub container_start_together: bool,
    pub container_tmpfs_dirs: Option<&'static str>,
    pub container_tmpfs_files: Option<&'static str>,
    pub container_tmpfs_path: Option<&'static str>,
    pub container_tmpfs_path_bytes: Option<&'static str>,
    pub container_wait_for_peer: bool,
    pub database_file: bool,
    pub event_descriptors: Option<&'static str>,
    pub event_objects: Option<&'static str>,
    pub extra_stream_connections: Option<&'static str>,
    pub fork_vm_cpu_masks: Option<&'static str>,
    pub initial_stack_pages: Option<&'static str>,
    pub launch_contention: bool,
    pub launch_exec: bool,
    pub launch_fork_group: bool,
    pub launch_recovery: bool,
    pub linux_core_threads: usize,
    pub linux_diagnostic: bool,
    pub linux_exec_threads: usize,
    pub linux_executable: Option<&'static str>,
    pub linux_fork_vm_vcpus: Option<&'static str>,
    pub linux_listen_port: Option<&'static str>,
    pub linux_mode: Option<&'static str>,
    pub linux_restart_on_tempfail: bool,
    pub linux_runtime_file: Option<&'static str>,
    pub linux_thread_pool: Option<&'static str>,
    pub local_socket_bytes: Option<&'static str>,
    pub local_stream_buffers: Option<&'static str>,
    pub loopback_client: bool,
    pub loopback_fork_vms: usize,
    pub loopback_image_files: Option<&'static str>,
    pub loopback_threads: Option<&'static str>,
    pub loopback_tmpfs_files: Option<&'static str>,
    pub loopback_tmpfs_mib: Option<&'static str>,
    pub loopback_tmpfs_path: Option<&'static str>,
    pub monitor_serial: bool,
    pub node_file_size: Option<&'static str>,
    pub package_descriptions: Option<&'static str>,
    pub peer_fork_vms: usize,
    pub peer_threads: Option<&'static str>,
    pub peer_tmpfs_files: Option<&'static str>,
    pub peer_tmpfs_mib: Option<&'static str>,
    pub peer_tmpfs_path: Option<&'static str>,
    pub pipe_buffers: Option<&'static str>,
    pub private_pair_copy: bool,
    pub private_stream: Option<&'static str>,
    pub process_memory_mib: Option<&'static str>,
    pub reserve_jit_range: bool,
    pub shared_anon_frames: Option<&'static str>,
    pub shared_file_pages: Option<&'static str>,
    pub shared_loopback: bool,
    pub shared_memory_pages: Option<&'static str>,
    pub smp_cores: Option<&'static str>,
    pub sparse_runs: Option<&'static str>,
    pub stream_peer_ipv4: Option<&'static str>,
    pub stream_peer_port: Option<&'static str>,
    pub syscall_exits: bool,
    pub unix_socket_names: Option<&'static str>,
    pub upstream_fork_vms: usize,
    pub upstream_image_files: Option<&'static str>,
    pub upstream_ipv4: Option<&'static str>,
    pub upstream_port: Option<&'static str>,
    pub upstream_threads: Option<&'static str>,
    pub vm_cpu_masks: Option<&'static str>,
    pub vm_quanta: Option<&'static str>,
    pub vm_vcpus: Option<&'static str>,
    pub workload_network: Option<&'static str>,
    pub workload_tmpfs_files: Option<&'static str>,
    pub workload_tmpfs_mib: Option<&'static str>,
    pub workload_tmpfs_path: Option<&'static str>,
    pub workload_tmpfs_path_bytes: Option<&'static str>,
}

impl LaunchConfig {
    pub const fn has_fork_pool(&self) -> bool {
        self.application_fork_vms + self.peer_fork_vms + self.upstream_fork_vms + self.loopback_fork_vms != 0
    }
}

const MODE: Option<&str> = option_env!("LINUX_MODE");
pub const LAUNCH: LaunchConfig = LaunchConfig {
    container: matches!(MODE, Some(mode) if matches!(mode.as_bytes(), b"container")),
    application_fork_vms: child_budget(option_env!("PRIMARY_FORK")),
    application_fork_threads: option_env!("PRIMARY_FORK_THREADS"),
    application_memory_mib: option_env!("PRIMARY_MEMORY_MIB"),
    application_threads: budget(option_env!("PRIMARY_THREADS"), BASE_THREAD_CAPACITY, THREAD_CONTEXT_LIMIT),
    check_guest_tables: enabled(option_env!("CHECK_GUEST_TABLES")),
    container_exec_after_listen: enabled(option_env!("CONTAINER_EXEC_AFTER_LISTEN")),
    container_runtime_dir: option_env!("CONTAINER_RUNTIME_DIR"),
    container_start_together: enabled(option_env!("CONTAINER_START_TOGETHER")),
    container_tmpfs_dirs: option_env!("CONTAINER_TMPFS_DIRS"),
    container_tmpfs_files: option_env!("CONTAINER_TMPFS_SLOTS"),
    container_tmpfs_path: option_env!("CONTAINER_TMPFS_PATH"),
    container_tmpfs_path_bytes: option_env!("CONTAINER_TMPFS_PATH_BYTES"),
    container_wait_for_peer: enabled(option_env!("CONTAINER_WAIT_FOR_PEER")),
    database_file: enabled(option_env!("LINUX_SQLITE_FILE")),
    event_descriptors: option_env!("EVENT_DESCRIPTORS"),
    event_objects: option_env!("EVENT_OBJECTS"),
    extra_stream_connections: option_env!("EXTRA_STREAM_CONNECTIONS"),
    fork_vm_cpu_masks: option_env!("WORKER_CPU_MASKS"),
    initial_stack_pages: option_env!("INITIAL_STACK_PAGES"),
    launch_contention: option_env!("LAUNCH_CONTENTION").is_some(),
    launch_exec: option_env!("LAUNCH_EXEC").is_some(),
    launch_fork_group: option_env!("LAUNCH_FORK_GROUP").is_some(),
    launch_recovery: option_env!("LAUNCH_RECOVERY").is_some(),
    linux_core_threads: budget(option_env!("LINUX_CORE_THREADS"), 1, THREAD_CONTEXT_LIMIT),
    linux_diagnostic: enabled(option_env!("LINUX_DIAGNOSTIC")),
    linux_exec_threads: budget(option_env!("LINUX_EXEC_THREADS"), 1, THREAD_CONTEXT_LIMIT),
    linux_executable: option_env!("LINUX_EXECUTABLE"),
    linux_fork_vm_vcpus: option_env!("LINUX_WORKER_VCPUS"),
    linux_listen_port: option_env!("LINUX_LISTEN_PORT"),
    linux_mode: MODE,
    linux_restart_on_tempfail: enabled(option_env!("LINUX_RESTART_ON_TEMPFAIL")),
    linux_runtime_file: option_env!("LINUX_RUNTIME_FILE"),
    linux_thread_pool: option_env!("LINUX_THREAD_POOL"),
    local_socket_bytes: option_env!("LOCAL_SOCKET_BYTES"),
    local_stream_buffers: option_env!("LOCAL_STREAM_BUFFERS"),
    loopback_client: enabled(option_env!("LOOPBACK_CLIENT")),
    loopback_fork_vms: child_budget(option_env!("LOOPBACK_FORK")),
    loopback_image_files: option_env!("LOOPBACK_IMAGE_FILES"),
    loopback_threads: option_env!("LOOPBACK_THREADS"),
    loopback_tmpfs_files: option_env!("LOOPBACK_TMPFS_SLOTS"),
    loopback_tmpfs_mib: option_env!("LOOPBACK_TMPFS_MIB"),
    loopback_tmpfs_path: option_env!("LOOPBACK_TMPFS_PATH"),
    monitor_serial: enabled(option_env!("MONITOR_SERIAL")),
    node_file_size: option_env!("NODE_FILE_SIZE"),
    package_descriptions: option_env!("PACKAGE_DESCRIPTIONS"),
    peer_fork_vms: child_budget(option_env!("PEER_FORK")),
    peer_threads: option_env!("PEER_THREADS"),
    peer_tmpfs_files: option_env!("PEER_TMPFS_SLOTS"),
    peer_tmpfs_mib: option_env!("PEER_TMPFS_MIB"),
    peer_tmpfs_path: option_env!("PEER_TMPFS_PATH"),
    pipe_buffers: option_env!("PIPE_BUFFERS"),
    private_pair_copy: enabled(option_env!("PRIVATE_PAIR_COPY")),
    private_stream: option_env!("PRIVATE_STREAM"),
    process_memory_mib: option_env!("LINUX_PREFORK_MIB"),
    reserve_jit_range: option_env!("RESERVE_JIT_RANGE").is_some(),
    shared_anon_frames: option_env!("SHARED_ANON_FRAMES"),
    shared_file_pages: option_env!("SHARED_FILE_PAGES"),
    shared_loopback: enabled(option_env!("SHARED_LOOPBACK")),
    shared_memory_pages: option_env!("SHARED_MEMORY_PAGES"),
    smp_cores: option_env!("SMP_CORES"),
    sparse_runs: option_env!("SPARSE_RUNS"),
    stream_peer_ipv4: option_env!("STREAM_PEER_IPV4"),
    stream_peer_port: option_env!("STREAM_PEER_PORT"),
    syscall_exits: enabled(option_env!("SYSCALL_EXITS")),
    unix_socket_names: option_env!("UNIX_SOCKET_NAMES"),
    upstream_fork_vms: child_budget(option_env!("SECOND_STREAM_FORK")),
    upstream_image_files: option_env!("SECOND_STREAM_IMAGE_FILES"),
    upstream_ipv4: option_env!("SECOND_STREAM_IPV4"),
    upstream_port: option_env!("SECOND_STREAM_PORT"),
    upstream_threads: option_env!("SECOND_STREAM_THREADS"),
    vm_cpu_masks: option_env!("VM_CPU_MASKS"),
    vm_quanta: option_env!("VM_QUANTA"),
    vm_vcpus: option_env!("VM_VCPUS"),
    workload_network: option_env!("WORKLOAD_NETWORK"),
    workload_tmpfs_files: option_env!("WORKLOAD_TMPFS_SLOTS"),
    workload_tmpfs_mib: option_env!("WORKLOAD_TMPFS_MIB"),
    workload_tmpfs_path: option_env!("WORKLOAD_TMPFS_PATH"),
    workload_tmpfs_path_bytes: option_env!("WORKLOAD_TMPFS_PATH_BYTES"),
};

#[test]
fn any_process_budget_can_enable_the_pool() {
    let mut launch = LAUNCH;
    launch.application_fork_vms = 0;
    launch.peer_fork_vms = 0;
    launch.upstream_fork_vms = 0;
    launch.loopback_fork_vms = 0;
    assert!(!launch.has_fork_pool());
    launch.application_fork_vms = 1;
    assert!(launch.has_fork_pool());
    launch.application_fork_vms = 0;
    launch.loopback_fork_vms = 1;
    assert!(launch.has_fork_pool());
}
