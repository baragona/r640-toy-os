// SPDX-License-Identifier: GPL-2.0-only
//! One build input boundary for the linker, monitor and guest binaries.
//! Keep optional text for paths, lists and sizes with consumer-specific limits.
//! Decode flags and fork counts once so all consumers agree on grants.
#![forbid(unsafe_code)]

use core::num::NonZeroU32;

const fn clock_divisor(input: Option<&str>, serial: bool) -> NonZeroU32 {
    let Some(text) = input else { return NonZeroU32::MIN };
    let value = match u32::from_str_radix(text, 10) {
        Ok(n) => n,
        Err(_) => 0,
    };
    let divisor = NonZeroU32::new(value).expect("diagnostic clock divisor must be positive");
    assert!(value == 1 || serial, "slow guest clocks require MONITOR_SERIAL=1");
    divisor
}

pub const BASE_THREAD_CAPACITY: usize = 4;

// The monitor checks this ceiling against the TSS and selector layout.
// RpcEndpoint numbers are independent of the local thread context index.
pub const FIRST_TSS_SELECTOR: usize = 5 * 8;
// One GDT page, with two eight-byte descriptor entries per task.
pub const THREAD_CONTEXT_LIMIT: usize = (4096 - FIRST_TSS_SELECTOR) / 16;

const fn enabled(value: Option<&str>) -> bool {
    matches!(value, Some(text) if matches!(text.as_bytes(), b"1"))
}

const FORK_VM_CAPACITY: usize = u16::MAX as usize - BASE_THREAD_CAPACITY;
const fn child_budget(value: Option<&str>) -> usize {
    optional_count(value, FORK_VM_CAPACITY)
}

const fn optional_count(value: Option<&str>, capacity: usize) -> usize {
    ResourceBudget::parse_allow_zero(value).resolve(0, capacity)
}
/// Missing or empty inputs inherit the consumer's layout-dependent default.
#[derive(Clone, Copy)]
pub struct ResourceBudget(Option<usize>);

impl ResourceBudget {
    pub(crate) const fn parse_allow_zero(input: Option<&str>) -> Self {
        match input {
            Some(s) if matches!(s.as_bytes(), b"0") => Self(Some(0)),
            _ => Self::parse(input),
        }
    }

    pub(crate) const fn parse(input: Option<&str>) -> Self {
        let Some(text) = input else { return Self(None) };
        if text.is_empty() { return Self(None); }
        let mut count = 0usize;
        let mut i = 0;
        while i < text.len() {
            let byte = text.as_bytes()[i];
            assert!(byte.is_ascii_digit());
            count = count * 10 + (byte - b'0') as usize;
            i += 1;
        }
        assert!(count > 0);
        Self(Some(count))
    }

    pub const fn resolve(self, default: usize, capacity: usize) -> usize {
        let Some(count) = self.0 else { return default };
        assert!(count <= capacity, "requested resource exceeds capacity");
        count
    }
}

pub const fn budget(value: Option<&str>, default: usize, capacity: usize) -> usize {
    ResourceBudget::parse(value).resolve(default, capacity)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NetworkGrant {
    Lan,
    Loopback,
    Private,
}

impl NetworkGrant {
    const fn parse(mode: Option<&str>) -> Self {
        match mode {
            None => Self::Lan,
            Some(text) => match text.as_bytes() {
                b"lan" => Self::Lan,
                b"loopback" => Self::Loopback,
                b"private" => Self::Private,
                _ => panic!("unknown workload network grant"),
            },
        }
    }
}

/// The auxiliary VM has one owner. Storage clients also reserve the exec
/// endpoint for a reader, released on writer exit or at a path barrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuxiliaryGrant {
    None,
    ForkGroup { restart_status: Option<u8> },
    StreamWriter { port: u16 },
    StoragePair { barrier: Option<&'static str> },
}

impl AuxiliaryGrant {
    const fn parse(kind: Option<&str>, barrier: Option<&'static str>,
                   restart: Option<&str>, bridge: Option<&str>) -> Self {
        let name = match kind { Some(name) => name, None => "" };
        assert!(restart.is_none() || matches!(name.as_bytes(), b"fork-group"));
        assert!(bridge.is_none() || matches!(name.as_bytes(), b"stream-writer"));
        match (name.as_bytes(), barrier) {
            (b"", None) => Self::None,
            (b"fork-group", None) => Self::ForkGroup {
                restart_status: match restart {
                    Some(text) => match u8::from_str_radix(text, 10) { Ok(status) => Some(status), Err(_) => panic!("invalid restart status") },
                    None => None,
                },
            },
            (b"stream-writer", None) => {
                let Some(text) = bridge else { panic!("missing bridge port") };
                let Ok(port) = u16::from_str_radix(text, 10) else { panic!("invalid bridge port") };
                assert!(port != 0);
                Self::StreamWriter { port }
            }
            (b"storage-pair", path) => {
                if let Some(path) = path {
                    assert!(matches!(path.as_bytes(), [b'/', _, ..]));
                }
                Self::StoragePair { barrier: path }
            }
            _ => panic!("incompatible auxiliary grant and storage barrier"),
        }
    }

    pub const fn has_fork_group(self) -> bool { matches!(self, Self::ForkGroup { .. }) }
    pub const fn has_stream_writer(self) -> bool { matches!(self, Self::StreamWriter { .. }) }
    pub const fn bridge_port(self) -> Option<u16> {
        match self { Self::StreamWriter { port } => Some(port), Self::None
                                                                    | Self::ForkGroup { .. }
                                                                    | Self::StoragePair { .. } => None }
    }
    pub const fn restart_status(self) -> Option<u8> {
        match self { Self::ForkGroup { restart_status } => restart_status, Self::None
                                                                               | Self::StreamWriter { .. }
                                                                               | Self::StoragePair { .. } => None }
    }
    pub const fn has_storage_pair(self) -> bool { matches!(self, Self::StoragePair { .. }) }
    pub const fn storage_barrier(self) -> Option<&'static str> {
        match self {
            Self::StoragePair { barrier } => barrier,
            Self::None | Self::ForkGroup { .. } | Self::StreamWriter { .. } => None,
        }
    }
}

pub struct LaunchConfig {
    pub container_tmpfs_mib: Option<&'static str>,
    pub toy_gateway: Option<&'static str>,
    pub toy_ipv4: Option<&'static str>,
    pub auxiliary: AuxiliaryGrant,
    pub image_memory_mib: usize,
    pub image_heap_pages: usize,
    pub container: bool,
    pub application_fork_vms: usize,
    pub application_fork_threads: ResourceBudget,
    pub application_memory_mib: Option<&'static str>,
    pub application_threads: usize,
    pub check_guest_tables: bool,
    pub container_exec_after_listen: bool,
    pub container_runtime_dir: Option<&'static str>,
    pub container_start_together: bool,
    pub container_tmpfs_dirs: ResourceBudget,
    pub container_tmpfs_files: Option<&'static str>,
    pub container_tmpfs_path: Option<&'static str>,
    pub container_tmpfs_path_bytes: ResourceBudget,
    pub container_wait_for_peer: bool,
    pub event_descriptors: ResourceBudget,
    pub event_objects: ResourceBudget,
    pub extra_stream_connections: ResourceBudget,
    pub fork_vm_cpu_masks: Option<&'static str>,
    pub initial_stack_pages: ResourceBudget,
    pub launch_exec: bool,
    pub linux_core_threads: usize,
    pub linux_diagnostic: bool,
    pub linux_exec_threads: usize,
    pub linux_fork_vm_vcpus: ResourceBudget,
    pub request_handler_port: Option<u16>,
    pub linux_listen_port: Option<&'static str>,
    pub linux_runtime_file: Option<&'static str>,
    pub linux_thread_pool: ResourceBudget,
    pub local_socket_bytes: ResourceBudget,
    pub local_stream_buffers: ResourceBudget,
    pub stream_connect_ipv4: Option<&'static str>,
    pub loopback_fork_vms: usize,
    pub loopback_image_files: Option<&'static str>,
    pub loopback_threads: ResourceBudget,
    pub loopback_tmpfs_dirs: ResourceBudget,
    pub loopback_tmpfs_files: Option<&'static str>,
    pub loopback_tmpfs_mib: Option<&'static str>,
    pub loopback_tmpfs_path: Option<&'static str>,
    pub monitor_serial: bool,
    pub diagnostic_clock_divisor: NonZeroU32,
    pub package_descriptions: ResourceBudget,
    pub peer_fork_vms: usize,
    pub peer_threads: ResourceBudget,
    pub peer_tmpfs_dirs: ResourceBudget,
    pub peer_tmpfs_files: Option<&'static str>,
    pub peer_tmpfs_mib: Option<&'static str>,
    pub peer_tmpfs_path: Option<&'static str>,
    pub pipe_buffers: ResourceBudget,
    pub private_pair_copy: bool,
    pub private_stream: Option<&'static str>,
    pub runtime_ept_leaf_mib: ResourceBudget,
    pub process_memory_mib: Option<&'static str>,
    pub reserve_jit_range: bool,
    pub shared_anon_frames: Option<&'static str>,
    pub shared_file_pages: ResourceBudget,
    pub stream_listen_ipv4: Option<&'static str>,
    pub shared_memory_pages: ResourceBudget,
    pub smp_cores: Option<&'static str>,
    pub sparse_runs: ResourceBudget,
    pub stream_peer_ipv4: Option<&'static str>,
    pub stream_peer_port: Option<&'static str>,
    pub syscall_exits: bool,
    pub unix_socket_names: ResourceBudget,
    pub upstream_fork_vms: usize,
    pub upstream_image_files: Option<&'static str>,
    pub upstream_ipv4: Option<&'static str>,
    pub upstream_port: Option<&'static str>,
    pub upstream_threads: ResourceBudget,
    pub vm_cpu_masks: Option<&'static str>,
    pub vm_quanta: Option<&'static str>,
    pub vm_vcpus: Option<&'static str>,
    pub workload_network: NetworkGrant,
    pub workload_tmpfs_dirs: ResourceBudget,
    pub workload_tmpfs_files: Option<&'static str>,
    pub workload_tmpfs_mib: Option<&'static str>,
    pub workload_tmpfs_path: Option<&'static str>,
    pub workload_tmpfs_path_bytes: ResourceBudget,
}

impl LaunchConfig {
    pub const fn has_fork_pool(&self) -> bool {
        // A threaded exec group owns its children directly. Independent
        // image banks share a pool only in the multi-service layout.
        (self.linux_core_threads == 1 && self.application_fork_vms != 0)
            || self.peer_fork_vms + self.upstream_fork_vms + self.loopback_fork_vms != 0
    }
}

const SERIAL: bool = enabled(option_env!("MONITOR_SERIAL"));

pub const LAUNCH: LaunchConfig = LaunchConfig {
    container_tmpfs_mib: option_env!("CONTAINER_TMPFS_MIB"),
    toy_gateway: option_env!("TOY_GATEWAY"),
    toy_ipv4: option_env!("TOY_IPV4"),
    auxiliary: AuxiliaryGrant::parse(option_env!("AUXILIARY_GRANT"), option_env!("STORAGE_BARRIER"),
        option_env!("LAUNCH_RESTART_STATUS"), option_env!("LAUNCH_BRIDGE_PORT")),
    image_memory_mib: optional_count(option_env!("IMAGE_MEMORY_MIB"), 128),
    image_heap_pages: optional_count(option_env!("IMAGE_HEAP_PAGES"), 32768),
    container: enabled(option_env!("IMAGE_CONTAINER")),
    application_fork_vms: child_budget(option_env!("PRIMARY_FORK")),
    application_fork_threads: ResourceBudget::parse_allow_zero(option_env!("PRIMARY_FORK_THREADS")),
    application_memory_mib: option_env!("PRIMARY_MEMORY_MIB"),
    application_threads: budget(option_env!("PRIMARY_THREADS"), BASE_THREAD_CAPACITY, THREAD_CONTEXT_LIMIT),
    check_guest_tables: enabled(option_env!("CHECK_GUEST_TABLES")),
    container_exec_after_listen: enabled(option_env!("CONTAINER_EXEC_AFTER_LISTEN")),
    container_runtime_dir: option_env!("CONTAINER_RUNTIME_DIR"),
    container_start_together: enabled(option_env!("CONTAINER_START_TOGETHER")),
    container_tmpfs_dirs: ResourceBudget::parse(option_env!("CONTAINER_TMPFS_DIRS")),
    container_tmpfs_files: option_env!("CONTAINER_TMPFS_SLOTS"),
    container_tmpfs_path: option_env!("CONTAINER_TMPFS_PATH"),
    container_tmpfs_path_bytes: ResourceBudget::parse(option_env!("CONTAINER_TMPFS_PATH_BYTES")),
    container_wait_for_peer: enabled(option_env!("CONTAINER_WAIT_FOR_PEER")),
    event_descriptors: ResourceBudget::parse(option_env!("EVENT_DESCRIPTORS")),
    event_objects: ResourceBudget::parse(option_env!("EVENT_OBJECTS")),
    extra_stream_connections: ResourceBudget::parse(option_env!("EXTRA_STREAM_CONNECTIONS")),
    fork_vm_cpu_masks: option_env!("WORKER_CPU_MASKS"),
    initial_stack_pages: ResourceBudget::parse(option_env!("INITIAL_STACK_PAGES")),
    launch_exec: option_env!("LAUNCH_EXEC").is_some(),
    linux_core_threads: budget(option_env!("LINUX_CORE_THREADS"), 1, THREAD_CONTEXT_LIMIT),
    linux_diagnostic: enabled(option_env!("LINUX_DIAGNOSTIC")),
    linux_exec_threads: budget(option_env!("LINUX_EXEC_THREADS"), 1, THREAD_CONTEXT_LIMIT),
    linux_fork_vm_vcpus: ResourceBudget::parse(option_env!("LINUX_WORKER_VCPUS")),
    request_handler_port: match optional_count(option_env!("REQUEST_HANDLER_PORT"), u16::MAX as usize) {
        0 => None,
        n => Some(n as u16),
    },
    linux_listen_port: option_env!("LINUX_LISTEN_PORT"),
    linux_runtime_file: option_env!("LINUX_RUNTIME_FILE"),
    linux_thread_pool: ResourceBudget::parse(option_env!("LINUX_THREAD_POOL")),
    local_socket_bytes: ResourceBudget::parse(option_env!("LOCAL_SOCKET_BYTES")),
    local_stream_buffers: ResourceBudget::parse(option_env!("LOCAL_STREAM_BUFFERS")),
    stream_connect_ipv4: option_env!("STREAM_CONNECT_IPV4"),
    loopback_fork_vms: child_budget(option_env!("LOOPBACK_FORK")),
    loopback_image_files: option_env!("LOOPBACK_IMAGE_FILES"),
    loopback_threads: ResourceBudget::parse(option_env!("LOOPBACK_THREADS")),
    loopback_tmpfs_dirs: ResourceBudget::parse(option_env!("LOOPBACK_TMPFS_DIRS")),
    loopback_tmpfs_files: option_env!("LOOPBACK_TMPFS_SLOTS"),
    loopback_tmpfs_mib: option_env!("LOOPBACK_TMPFS_MIB"),
    loopback_tmpfs_path: option_env!("LOOPBACK_TMPFS_PATH"),
    monitor_serial: SERIAL,
    diagnostic_clock_divisor: clock_divisor(option_env!("DIAGNOSTIC_CLOCK_DIVISOR"), SERIAL),
    package_descriptions: ResourceBudget::parse(option_env!("PACKAGE_DESCRIPTIONS")),
    peer_fork_vms: child_budget(option_env!("PEER_FORK")),
    peer_threads: ResourceBudget::parse(option_env!("PEER_THREADS")),
    peer_tmpfs_dirs: ResourceBudget::parse(option_env!("PEER_TMPFS_DIRS")),
    peer_tmpfs_files: option_env!("PEER_TMPFS_SLOTS"),
    peer_tmpfs_mib: option_env!("PEER_TMPFS_MIB"),
    peer_tmpfs_path: option_env!("PEER_TMPFS_PATH"),
    pipe_buffers: ResourceBudget::parse(option_env!("PIPE_BUFFERS")),
    private_pair_copy: enabled(option_env!("PRIVATE_PAIR_COPY")),
    private_stream: option_env!("PRIVATE_STREAM"),
    runtime_ept_leaf_mib: ResourceBudget::parse(option_env!("RUNTIME_EPT_LEAF_MIB")),
    process_memory_mib: option_env!("LINUX_PREFORK_MIB"),
    reserve_jit_range: option_env!("RESERVE_JIT_RANGE").is_some(),
    shared_anon_frames: option_env!("SHARED_ANON_FRAMES"),
    shared_file_pages: ResourceBudget::parse(option_env!("SHARED_FILE_PAGES")),
    stream_listen_ipv4: option_env!("STREAM_LISTEN_IPV4"),
    shared_memory_pages: ResourceBudget::parse(option_env!("SHARED_MEMORY_PAGES")),
    smp_cores: option_env!("SMP_CORES"),
    sparse_runs: ResourceBudget::parse(option_env!("SPARSE_RUNS")),
    stream_peer_ipv4: option_env!("STREAM_PEER_IPV4"),
    stream_peer_port: option_env!("STREAM_PEER_PORT"),
    syscall_exits: enabled(option_env!("SYSCALL_EXITS")),
    unix_socket_names: ResourceBudget::parse(option_env!("UNIX_SOCKET_NAMES")),
    upstream_fork_vms: child_budget(option_env!("SECOND_STREAM_FORK")),
    upstream_image_files: option_env!("SECOND_STREAM_IMAGE_FILES"),
    upstream_ipv4: option_env!("SECOND_STREAM_IPV4"),
    upstream_port: option_env!("SECOND_STREAM_PORT"),
    upstream_threads: ResourceBudget::parse(option_env!("SECOND_STREAM_THREADS")),
    vm_cpu_masks: option_env!("VM_CPU_MASKS"),
    vm_quanta: option_env!("VM_QUANTA"),
    vm_vcpus: option_env!("VM_VCPUS"),
    workload_network: NetworkGrant::parse(option_env!("WORKLOAD_NETWORK")),
    workload_tmpfs_dirs: ResourceBudget::parse(option_env!("WORKLOAD_TMPFS_DIRS")),
    workload_tmpfs_files: option_env!("WORKLOAD_TMPFS_SLOTS"),
    workload_tmpfs_mib: option_env!("WORKLOAD_TMPFS_MIB"),
    workload_tmpfs_path: option_env!("WORKLOAD_TMPFS_PATH"),
    workload_tmpfs_path_bytes: ResourceBudget::parse(option_env!("WORKLOAD_TMPFS_PATH_BYTES")),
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
    launch.linux_core_threads = 3;
    assert!(!launch.has_fork_pool());
    launch.linux_core_threads = 1;
    assert!(launch.has_fork_pool());
    launch.application_fork_vms = 0;
    launch.loopback_fork_vms = 1;
    assert!(launch.has_fork_pool());
}

#[test]
fn network_grants_and_resource_defaults() {
    assert!(matches!(NetworkGrant::parse(None), NetworkGrant::Lan));
    assert!(matches!(NetworkGrant::parse(Some("private")), NetworkGrant::Private));
    assert!(matches!(NetworkGrant::parse(Some("loopback")), NetworkGrant::Loopback));
    assert_eq!(ResourceBudget::parse(Some("")).resolve(3, 4), 3);
    assert_eq!(ResourceBudget::parse(Some("4")).resolve(3, 4), 4);
}

#[test]
fn auxiliary_grants_select_one_owner() {
    use AuxiliaryGrant as Grant;
    assert_eq!(Grant::parse(None, None, None, None), Grant::None);
    assert!(Grant::parse(Some("fork-group"), None, None, None).has_fork_group());
    assert_eq!(Grant::parse(Some("fork-group"), None, Some("42"), None).restart_status(), Some(42));
    assert_eq!(Grant::parse(Some("stream-writer"), None, None, Some("9123")).bridge_port(), Some(9123));
    let pair = Grant::parse(Some("storage-pair"), Some("/ready"), None, None);
    assert!(pair.has_storage_pair());
    assert_eq!(pair.storage_barrier(), Some("/ready"));
    assert_eq!(Grant::parse(Some("storage-pair"), None, None, None).storage_barrier(), None);
}

#[test]
#[should_panic]
fn a_stream_writer_cannot_receive_a_storage_barrier() {
    AuxiliaryGrant::parse(Some("stream-writer"), Some("/ready"), None, Some("9123"));
}

#[test]
fn guest_clock_defaults_to_real_time() {
    assert_eq!(clock_divisor(None, false).get(), 1);
    assert_eq!(clock_divisor(Some("1"), false).get(), 1);
    assert_eq!(clock_divisor(Some("20"), true).get(), 20);
}

#[test]
#[should_panic(expected = "must be positive")]
fn guest_clock_cannot_stop() {
    clock_divisor(Some("0"), true);
}

#[test]
#[should_panic(expected = "require MONITOR_SERIAL")]
fn slow_guest_clock_requires_visible_diagnostics() {
    clock_divisor(Some("20"), false);
}
