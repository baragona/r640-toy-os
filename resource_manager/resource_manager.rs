#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Resource manager guest: at boot, sets each VM's CPU affinity, quantum and vCPU count, and installs signal and
// control grants between VMs through monitor calls. The monitor enforces the grants; this guest only chooses them.
use crate::shared_memory_mappings::guest_memory_layout;
use toy_abi::guest_layout::{BASE_VMS, BaseVm, LAUNCH, LaunchGrants};
use toy_abi::resource_manager_calls::{self as calls, ContainerGrants, ContainerId};
mod scheduling_policy;
use ::resource_manager::placement::{self, RuntimePair};
use core::arch::x86_64::__cpuid_count;
#[allow(dead_code)]
use toy_abi::launch_packet_limits;

// Commands have no payload. Queries and calls returning handles decode
// their own replies at the call site.
#[track_caller]
fn issue(operation: u32, operand: u32) {
    assert_eq!(__cpuid_count(operation, operand).eax, 0);
}

// A missing override uses the whole grant, including high-numbered CPUs.
fn place(schedule: u32, override_mask: u32) {
    if override_mask == 0 {
        issue(calls::USE_GRANTED_CPUS + schedule, 0);
    } else {
        issue(calls::SET_AFFINITY + schedule, override_mask);
    }
}

#[track_caller]
fn expect_rejection(operation: u32, operand: u32) {
    assert_eq!(__cpuid_count(operation, operand).eax, u32::MAX);
}

fn create_container(schedule: u32, grants: ContainerGrants) -> ContainerId {
    let reply = __cpuid_count(calls::CREATE_CONTAINER, grants.launch_packet(namespace(schedule)));
    ContainerId::from_token(reply.eax).expect("container creation failed")
}

fn namespace(schedule: u32) -> u32 {
    let handle = __cpuid_count(calls::FIND_NAMESPACE + schedule, 0).eax;
    assert_ne!(handle, u32::MAX);
    handle
}

fn control_grant(schedule: u32, retiring: bool, destination: u32) -> u32 {
    let rights = __cpuid_count(calls::FIND_CONTROL + schedule, 0);
    let handle = if retiring { rights.ebx } else { rights.eax };
    assert_ne!(handle, u32::MAX);
    handle << 8 | destination
}

fn service_schedule(base: usize) -> u32 {
    BASE_VMS.iter().position(|vm| matches!(vm, BaseVm::Service(start) if *start == base))
        .expect("no service owns this endpoint range") as u32
}

fn grant_reply(endpoint_index: u32, vm: u32, vcpu_index: u32) -> (u32, u32) {
    let available = __cpuid_count(calls::FIND_RPC_ENDPOINT, endpoint_index);
    assert_ne!(available.eax, u32::MAX);
    assert_eq!(available.ebx, u32::MAX);
    let binding = available.eax << 8 | vcpu_index;
    issue(calls::BIND_REPLY + vm, binding);
    let (service, base) = if endpoint_index >= guest_memory_layout::UPSTREAM_RPC_ENDPOINT_BASE as u32
    {
        let (page_pool_index, layout) = guest_memory_layout::PROCESS_LAYOUTS
            .iter()
            .enumerate()
            .find(|(_, layout)| layout.local(endpoint_index as usize).is_some())
            .expect("unallocated reply");
        (
            guest_memory_layout::ADDITIONAL_SCHEDULE as u32 + 2 * page_pool_index as u32 + 1,
            layout.endpoint_index,
        )
    } else if guest_memory_layout::PRIVATE_ETHERNET
        && endpoint_index >= guest_memory_layout::SOCKET_ENDPOINTS as u32
    {
        (service_schedule(guest_memory_layout::SOCKET_ENDPOINTS), guest_memory_layout::SOCKET_ENDPOINTS)
    } else {
        (service_schedule(0), 0)
    };
    let destination = guest_memory_layout::SOCKET_BELL_BASE + endpoint_index - base as u32;
    let reply = __cpuid_count(calls::FIND_RPC_ENDPOINT, endpoint_index).ebx;
    assert_ne!(reply, u32::MAX);
    let grant = reply << 8 | destination;
    issue(calls::GRANT + namespace(service), grant);
    (available.eax, grant)
}

fn create_suspended(vm: u32, argument: u64, parked: bool) {
    let operand = calls::create_operand(vm, u16::try_from(argument).unwrap(), parked);
    let create = calls::CREATE_VM + namespace(vm);
    assert_eq!(__cpuid_count(calls::REMAINING_COUNT | vm, 0).eax, 0);
    issue(create, operand);
    #[cfg(linux_diagnostic)]
    expect_rejection(create, operand);
}

fn reserve_page_pool(vm: u32) -> u32 {
    let page_pool_index = __cpuid_count(calls::FREE_PAGE_POOL, 0).eax;
    assert_ne!(page_pool_index, u32::MAX);
    assign_page_pool(vm, page_pool_index);
    page_pool_index
}

fn assign_page_pool(vm: u32, page_pool_index: u32) {
    let ns = namespace(vm);
    #[cfg(linux_diagnostic)]
    expect_rejection(calls::CREATE_VM + ns, vm);
    issue(calls::ASSIGN_MEMORY + ns, page_pool_index);
    #[cfg(linux_diagnostic)]
    expect_rejection(calls::ASSIGN_MEMORY + namespace(4), page_pool_index);
}

type CpuCounts = [u32; scheduling_policy::QUANTA.len()];
type ManagedProcess = (ContainerId, u32);
const EXEC_REQUEST: &[u8] = include_bytes!(env!("CONTAINER_EXEC_REQUEST"));

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingStart {
    None,
    Writer,
    WriterThenReader,
    Reader,
}

struct ResourceManager {
    counts: CpuCounts,
    container: ContainerId,
    peer_container: Option<ContainerId>,
    upstream_container: Option<ManagedProcess>,
    companion_container: Option<ManagedProcess>,
    health_pid: Option<u32>,
    stop_application: bool,
    pending: PendingStart,
}

static CONTROL: ::resource_manager::control_port::ControlPort = ::resource_manager::control_port::ControlPort::EMPTY;

pub(crate) fn run(buffer: &mut [u8]) -> ! {
    use ::resource_manager::control_port::{ControlRequest, ControlResult};
    let boot = __cpuid_count(calls::REGISTER_CONTROL, core::ptr::addr_of!(CONTROL) as usize as u32);
    assert_eq!(boot.eax, 0);
    let mut manager = (boot.ebx != 0).then(ResourceManager::launch);
    let mut running = [None; BASE_VMS.len() + guest_memory_layout::ADDITIONAL_PROCESSES];
    let mut upload = ::resource_manager::control_port::ControlUpload::new(buffer);
    loop {
        issue(calls::WAIT + calls::WAIT_HANDLE, 0);
        CONTROL.receive(&mut upload, |request| {
            let bytes = match request {
                ControlRequest::Stop(id) => {
                    return if placement::stop(&mut running, id, stop_runtime) {
                        ControlResult::Stopped
                    } else { ControlResult::UnknownContainer };
                }
                ControlRequest::Run(bytes) => bytes,
            };
            let Some(image) = toy_abi::image_handoff::ImageHandoff::parse(bytes) else {
                return ControlResult::InvalidImage;
            };
            let Ok(address) = u32::try_from(bytes.as_ptr() as usize) else { return ControlResult::Unsupported };
            let stage = || {
                core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::Release);
                let result = __cpuid_count(calls::STAGE_IMAGE, address);
                core::hint::black_box(bytes);
                result.eax == 0
            };
            if manager.is_some() {
                return if stage() { ControlResult::Verified } else { ControlResult::Unsupported };
            }
            let pool = __cpuid_count(calls::FREE_PAGE_POOL, 0).eax;
            if pool == u32::MAX { return ControlResult::Unsupported; }
            let Some(id) = placement::launch(&mut running, runtime_pairs(), image.limits.ipv4,
                pair_available, |pair| {
                    if !stage() { return None; }
                    start_staged(pair, pool)
                }) else { return ControlResult::Unsupported };
            CONTROL.token.store(id.token(), core::sync::atomic::Ordering::Relaxed);
            ControlResult::Started
        });
        if let Some(manager) = &mut manager { manager.handle_notification(); }
    }
}

// Retirement rings the manager doorbell after the last queue claim drops.
// WAIT consumes a pending notification if retirement won the race.
fn stop_runtime(owner: ContainerId) -> bool {
    loop {
        match __cpuid_count(owner.call_leaf(calls::STOP_CONTAINER), 0).eax {
            0 => return true,
            u32::MAX => return false,
            _ => issue(calls::WAIT + calls::WAIT_HANDLE, 0),
        }
    }
}

fn runtime_pairs() -> impl Iterator<Item = RuntimePair> {
    let base = BASE_VMS.iter().enumerate().filter_map(|(service, vm)| {
        let BaseVm::Service(endpoint) = *vm else { return None };
        let application = BASE_VMS.iter().position(|vm| match vm {
            BaseVm::Process(grant) if grant.image.is_some() => endpoint == guest_memory_layout::SOCKET_ENDPOINTS,
            BaseVm::Process(LaunchGrants::APPLICATION) => endpoint == 0,
            BaseVm::Process(_) | BaseVm::NicDriver | BaseVm::Service(_) => false,
        })?;
        Some(RuntimePair {
            application: application.try_into().ok()?,
            service: service.try_into().ok()?,
            endpoint: endpoint.try_into().ok()?,
        })
    });
    base.chain(guest_memory_layout::PROCESS_LAYOUTS.iter().enumerate().filter_map(|(index, layout)| {
        let schedule = guest_memory_layout::ADDITIONAL_SCHEDULE.checked_add(index.checked_mul(2)?)?;
        Some(RuntimePair {
            application: schedule.try_into().ok()?,
            service: schedule.checked_add(1)?.try_into().ok()?,
            endpoint: layout.endpoint_index.try_into().ok()?,
        })
    }))
}

fn pair_available(pair: RuntimePair) -> bool {
    [pair.application, pair.service].into_iter().all(|schedule| {
        let capacity = __cpuid_count(calls::CAPACITY + schedule, 0);
        capacity.eax != 0 && capacity.eax != u32::MAX && capacity.ebx != 0
    })
}

fn start_staged(pair: RuntimePair, pool: u32) -> Option<ContainerId> {
    let RuntimePair { application, service, endpoint } = pair;
    for (schedule, default) in [(application, 4), (service, 1)] {
        let quantum = scheduling_policy::QUANTA.get(usize::try_from(schedule).ok()?)
            .unwrap_or(scheduling_policy::QUANTA.get(default)?);
        place(schedule, 0);
        issue(calls::SET_QUANTUM + schedule, *quantum);
    }
    let owner = create_container(application, ContainerGrants::default());
    assign_page_pool(application, pool);
    let operand = calls::create_operand(application, launch_packet_limits::EXEC as u16, false);
    if __cpuid_count(calls::CREATE_VM + namespace(application), operand).eax != 0 {
        issue(owner.call_leaf(calls::STOP_CONTAINER), 0);
        return None;
    }
    issue(owner.call_leaf(calls::ATTACH_SERVICE_VM), namespace(service));
    create_suspended(service, launch_packet_limits::MAIN, false);
    grant_reply(endpoint, application, 0);
    issue(calls::RESUME + service, 0);
    issue(calls::RESUME + application, 0);
    Some(owner)
}

fn validate_launch() {
    let storage_pair = LAUNCH.auxiliary.has_storage_pair();
    let exec = guest_memory_layout::EXEC_CHILD;
    let request = EXEC_REQUEST;
    let together = LAUNCH.container_start_together;
    let wait_for_peer = LAUNCH.container_wait_for_peer;
    assert!(!(together && wait_for_peer));
    assert!(
        !(together || wait_for_peer) || guest_memory_layout::PRIVATE_ETHERNET && request.is_empty()
    );
    let after_listen = guest_memory_layout::EXEC_AFTER_LISTEN;
    assert!(!after_listen || exec && !storage_pair && !request.is_empty());
    let fork_child = LAUNCH.auxiliary.has_fork_group();
    let stream_writer = LAUNCH.auxiliary.has_stream_writer();
    assert!(!(storage_pair || exec) || scheduling_policy::VCPUS[0] > 0);
    assert!(
        !(storage_pair || stream_writer || fork_child || guest_memory_layout::PRIVATE_ETHERNET)
            || scheduling_policy::VCPUS[3] > 0
    );
    // Cancel before installing rights or starting any member. The
    // normal boot below must be able to reclaim the same namespace and bank.
    #[cfg(linux_diagnostic)]
    if guest_memory_layout::PRIVATE_ETHERNET {
        let token = create_container(4, ContainerGrants::default());
        let page_pool_index = reserve_page_pool(4);
        issue(token.call_leaf(calls::STOP_CONTAINER), 0);
        assert_eq!(__cpuid_count(calls::FREE_PAGE_POOL, 0).eax, page_pool_index);
        expect_rejection(token.call_leaf(calls::STOP_CONTAINER), 0);
    }
}

fn configure_cpus() -> (CpuCounts, u32) {
    let storage_pair = LAUNCH.auxiliary.has_storage_pair();
    let mut counts = [0; scheduling_policy::QUANTA.len()];
    let mut linux_mask = 0;
    for (vm_index, &quantum) in scheduling_policy::QUANTA.iter().enumerate() {
        let grant = __cpuid_count(calls::CAPACITY + vm_index as u32, 0);
        assert!(grant.eax != u32::MAX && grant.ebx != 0);
        let mask = if LAUNCH.vm_cpu_masks.unwrap_or("").is_empty() {
            0
        } else {
            scheduling_policy::MASKS[vm_index]
        };
        assert_eq!(mask & grant.ebx, mask);
        // The file contention and recovery workloads each run a single
        // thread per VM. Other workloads use the configured scheduling policy.
        let count = if vm_index == 4 && storage_pair {
            1
        } else {
            grant.eax.min(scheduling_policy::VCPUS[vm_index])
        };
        counts[vm_index] = count;
        if vm_index == 4 {
            linux_mask = mask;
        }
        let schedule = vm_index as u32;
        place(schedule, mask);
        issue(calls::SET_QUANTUM + schedule, quantum);
    }
    (counts, linux_mask)
}

fn install_signals(counts: &CpuCounts) -> PendingStart {
    let storage_pair = LAUNCH.auxiliary.has_storage_pair();
    let exec = guest_memory_layout::EXEC_CHILD;
    let wait_for_peer = LAUNCH.container_wait_for_peer;
    let after_listen = guest_memory_layout::EXEC_AFTER_LISTEN;
    let fork_child = LAUNCH.auxiliary.has_fork_group();
    let stream_writer = LAUNCH.auxiliary.has_stream_writer();
    if after_listen || wait_for_peer {
        // Wake the primary client on peer listen, or the health process on primary listen.
        let (base, target) = if wait_for_peer {
            (guest_memory_layout::SOCKET_ENDPOINTS, LaunchGrants::APPLICATION)
        } else {
            (0, LaunchGrants::EXEC_GROUP)
        };
        let service = service_schedule(base);
        let waiter = target.unique_vm(&BASE_VMS.map(BaseVm::domain_kind), |_| true)
            .expect("listener must have one waiting process") as u32;
        let signal = control_grant(waiter, false, guest_memory_layout::LISTENER_READY_SIGNAL);
        issue(calls::GRANT + namespace(service), signal);
    }
    if storage_pair && LAUNCH.auxiliary.storage_barrier().is_some() {
        let signal = control_grant(0, false, guest_memory_layout::CONTENTION_READER_SIGNAL);
        issue(calls::GRANT + namespace(1), signal);
    }
    if storage_pair {
        let right = control_grant(3, true, guest_memory_layout::WRITER_RETIRE_HANDLE);
        issue(calls::GRANT + namespace(1), right);
    }
    for vm in [0, 3] {
        if counts[vm as usize] == 0
            || storage_pair
            || vm == 0 && exec
            || vm == 3 && (stream_writer || fork_child || guest_memory_layout::PRIVATE_ETHERNET)
        {
            continue;
        }
        // Install wait in the receiver and the matching signal in the network and file service.
        issue(calls::GRANT + namespace(vm), calls::WAIT_HANDLE << 8);
        let signal = control_grant(vm, false, vm);
        issue(calls::GRANT + namespace(1), signal);
    }
    if cfg!(linux_diagnostic) && !storage_pair && !exec && counts[0] != 0 {
        let operand = calls::PAGE_BASE << 8 | 1;
        issue(calls::GRANT + namespace(0), operand);
    }
    if !storage_pair {
        PendingStart::None
    } else if LAUNCH.auxiliary.storage_barrier().is_some() {
        PendingStart::Writer
    } else {
        PendingStart::WriterThenReader
    }
}

fn reserve_application() -> (ContainerId, u32) {
    let storage_pair = LAUNCH.auxiliary.has_storage_pair();
    let exec = guest_memory_layout::EXEC_CHILD;
    let fork_child = LAUNCH.auxiliary.has_fork_group();
    let stream_writer = LAUNCH.auxiliary.has_stream_writer();
    let container = create_container(
        4,
        ContainerGrants {
            attach_fork_vm: fork_child
                || (0..guest_memory_layout::FORK_VM_COUNT).any(|index| {
                    !LAUNCH.has_fork_pool() || guest_memory_layout::is_application_fork_vm(index)
                }),
            managed_exec: !EXEC_REQUEST.is_empty(),
        },
    );
    #[cfg(linux_diagnostic)]
    {
        expect_rejection(calls::CREATE_CONTAINER, namespace(4));
        expect_rejection(container.call_leaf(calls::ATTACH_PROCESS_VM), namespace(4));
        expect_rejection(container.call_leaf(calls::ATTACH_PROCESS_VM), namespace(2));
    }
    let attach = |schedule| {
        issue(container.call_leaf(calls::ATTACH_PROCESS_VM), namespace(schedule));
    };
    if storage_pair || exec {
        attach(0);
    }
    if stream_writer || storage_pair || fork_child {
        attach(3);
    }
    for fork_vm in 0..guest_memory_layout::FORK_VM_COUNT {
        if !LAUNCH.has_fork_pool() || guest_memory_layout::is_application_fork_vm(fork_vm) {
            attach(guest_memory_layout::FORK_VM_SCHEDULE as u32 + fork_vm as u32);
        }
    }
    // Assign each Linux instance a distinct bank before creating any vCPUs.
    // All banks start unowned. A successful transfer consumes the bank handle.
    #[cfg(linux_diagnostic)]
    {
        let ns = namespace(4);
        let page_pool_index = reserve_page_pool(4);
        expect_rejection(calls::CANCEL_MEMORY + ns, page_pool_index + 1);
        issue(calls::CANCEL_MEMORY + ns, page_pool_index);
        expect_rejection(calls::CREATE_VM + ns, 4);
    }
    if storage_pair || exec {
        reserve_page_pool(0);
    }
    if stream_writer || storage_pair || fork_child {
        reserve_page_pool(3);
    }
    let _main_page_pool = reserve_page_pool(4);
    (container, _main_page_pool)
}

fn create_auxiliaries(
    counts: &CpuCounts,
    container: ContainerId,
    reader_held: bool,
) -> Option<ContainerId> {
    let storage_pair = LAUNCH.auxiliary.has_storage_pair();
    let exec = guest_memory_layout::EXEC_CHILD;
    let after_listen = guest_memory_layout::EXEC_AFTER_LISTEN;
    let fork_child = LAUNCH.auxiliary.has_fork_group();
    let stream_writer = LAUNCH.auxiliary.has_stream_writer();
    // Establish auxiliary VMs and their reply channels before any service runs.
    if counts[0] != 0 {
        create_suspended(
            0,
            if exec {
                launch_packet_limits::EXEC
            } else if storage_pair {
                launch_packet_limits::STORAGE_READER
            } else {
                launch_packet_limits::MAIN
            },
            (storage_pair && !reader_held) || after_listen,
        );
    }
    let mut peer_container = None;
    if guest_memory_layout::PRIVATE_ETHERNET {
        let client = create_container(
            2,
            ContainerGrants {
                attach_fork_vm: guest_memory_layout::PEER_CHILDREN != 0,
                managed_exec: false,
            },
        );
        assert_ne!(client, container);
        peer_container = Some(client);
        if LAUNCH.has_fork_pool() {
            for fork_vm in 0..guest_memory_layout::PEER_CHILDREN {
                issue(
                    client.call_leaf(calls::ATTACH_PROCESS_VM),
                    namespace(guest_memory_layout::FORK_VM_SCHEDULE as u32 + fork_vm as u32),
                );
            }
        }
        expect_rejection(container.call_leaf(calls::ATTACH_SERVICE_VM), namespace(3));
        issue(container.call_leaf(calls::ATTACH_SERVICE_VM), namespace(1));
        issue(client.call_leaf(calls::ATTACH_SERVICE_VM), namespace(3));
    }
    if counts[3] != 0 {
        let variant = if storage_pair {
            launch_packet_limits::STORAGE_WRITER
        } else if stream_writer {
            launch_packet_limits::STREAM_WRITER
        } else {
            launch_packet_limits::MAIN
        };
        create_suspended(3, variant, false);
    }
    if storage_pair || exec {
        grant_reply(guest_memory_layout::exec_thread_endpoint_index(0) as u32, 0, 0);
    }
    for vcpu_index in 1..guest_memory_layout::CORE_THREADS {
        grant_reply(guest_memory_layout::core_thread_endpoint_index(vcpu_index) as u32, 3, 0);
    }
    for vcpu_index in 1..guest_memory_layout::EXEC_THREADS {
        grant_reply(guest_memory_layout::exec_thread_endpoint_index(vcpu_index) as u32, 0, 0);
    }
    if storage_pair || stream_writer || fork_child {
        grant_reply(guest_memory_layout::BASE_THREAD_CAPACITY as u32 - 1, 3, 0);
    }
    peer_container
}

fn create_network_vm(counts: &CpuCounts) {
    let together = LAUNCH.container_start_together;
    let wait_for_peer = LAUNCH.container_wait_for_peer;
    let after_listen = guest_memory_layout::EXEC_AFTER_LISTEN;
    if guest_memory_layout::PRIVATE_ETHERNET {
        assert!((after_listen || together || wait_for_peer) && counts[2] > 0);
        reserve_page_pool(2);
        create_suspended(2, launch_packet_limits::EXEC, false);
        let dedicated =
            if LAUNCH.has_fork_pool() { 1 } else { guest_memory_layout::PEER_THREAD_CAPACITY };
        for vcpu_index in 0..dedicated {
            grant_reply((guest_memory_layout::SOCKET_ENDPOINTS + vcpu_index) as u32, 2, 0);
        }
    } else if counts[2] != 0 {
        let device = __cpuid_count(calls::FIND_DEVICE + namespace(2), 0).eax;
        assert_ne!(device, u32::MAX);
        #[cfg(linux_diagnostic)]
        expect_rejection(calls::ASSIGN_DEVICE + namespace(2), device);
        create_suspended(2, launch_packet_limits::MAIN, false);
        #[cfg(linux_diagnostic)]
        expect_rejection(calls::SET_AFFINITY + 2, 1);
        #[cfg(linux_diagnostic)]
        expect_rejection(calls::ASSIGN_DEVICE + namespace(0), device);
        issue(calls::ASSIGN_DEVICE + namespace(2), device);
        issue(calls::RESUME + 2, 0);
    }
}

fn launch_services(linux_mask: u32) -> (Option<ManagedProcess>, Option<ManagedProcess>) {
    let mut upstream_container = None;
    let mut companion_container = None;
    for (page_pool_index, layout) in guest_memory_layout::PROCESS_LAYOUTS.iter().enumerate() {
        let process =
            guest_memory_layout::ADDITIONAL_SCHEDULE as u32 + 2 * page_pool_index as u32;
        let service = process + 1;
        for (schedule, quantum) in
            [(process, scheduling_policy::QUANTA[4]), (service, scheduling_policy::QUANTA[1])]
        {
            place(schedule, linux_mask);
            issue(calls::SET_QUANTUM + schedule, quantum);
        }
        let owner = create_container(
            process,
            ContainerGrants { attach_fork_vm: layout.fork_vms != 0, managed_exec: false },
        );
        for fork_vm in layout.first_fork_vm..layout.first_fork_vm + layout.fork_vms {
            let schedule = (guest_memory_layout::FORK_VM_SCHEDULE + fork_vm) as u32;
            issue(owner.call_leaf(calls::ATTACH_PROCESS_VM), namespace(schedule));
        }
        if page_pool_index == 0 {
            upstream_container = Some((owner, process));
        } else {
            companion_container = Some((owner, process));
            let (service, client) =
                if guest_memory_layout::PAIR_COPY { (service, process - 2) } else { (1, process) };
            let signal = control_grant(client, false, guest_memory_layout::LISTENER_READY_SIGNAL);
            issue(calls::GRANT + namespace(service), signal);
        }
        issue(owner.call_leaf(calls::ATTACH_SERVICE_VM), namespace(service));
        reserve_page_pool(process);
        create_suspended(service, launch_packet_limits::MAIN, false);
        let replica = page_pool_index == 1 && guest_memory_layout::PAIR_COPY;
        let parked = if page_pool_index == 0 {
            guest_memory_layout::PAIR_COPY
        } else {
            guest_memory_layout::LOOPBACK_SERVICE
        };
        create_suspended(
            process,
            if replica { launch_packet_limits::MAIN } else { launch_packet_limits::EXEC },
            parked,
        );
        for vcpu_index in 0..if layout.fork_vms == 0 { layout.threads } else { 1 } {
            grant_reply((layout.endpoint_index + vcpu_index) as u32, process, 0);
        }
        issue(calls::RESUME + service, 0);
    }
    (upstream_container, companion_container)
}

fn start_application(counts: &CpuCounts, _main_page_pool: u32) {
    let wait_for_peer = LAUNCH.container_wait_for_peer;
    if LAUNCH.image_heap_pages != 0 {
        issue(calls::SET_HEAP_PAGES + namespace(4), LAUNCH.image_heap_pages as u32);
    }
    create_suspended(4, launch_packet_limits::MAIN, wait_for_peer);
    #[cfg(linux_diagnostic)]
    expect_rejection(calls::CANCEL_MEMORY + namespace(4), _main_page_pool);
    #[cfg(linux_diagnostic)]
    expect_rejection(calls::SET_HEAP_PAGES + namespace(4), 0);
    let (_endpoint_handle, _grant) = grant_reply(0, 4, 0);
    #[cfg(linux_diagnostic)]
    {
        // Slot zero is suspended until these initial bindings are complete.
        expect_rejection(calls::UNBIND_REPLY, _endpoint_handle);
        issue(calls::REVOKE + namespace(1), _grant);
        issue(calls::UNBIND_REPLY, _endpoint_handle);
        grant_reply(0, 4, 0);
    }
    for vcpu_index in (1..counts[4]).rev() {
        issue(calls::CREATE_VCPU + 4, vcpu_index);
        #[cfg(linux_diagnostic)]
        expect_rejection(calls::CREATE_VCPU + 4, vcpu_index);
        grant_reply(
            guest_memory_layout::application_thread_endpoint_index(vcpu_index as usize) as u32,
            4,
            vcpu_index,
        );
        issue(calls::RESUME + 4, vcpu_index);
    }
}

fn start_fork_pool(linux_mask: u32) {
    const FORK_VMS: usize = guest_memory_layout::FORK_VM_COUNT;
    const OVERRIDES: Option<[u32; FORK_VMS]> = scheduling_policy::fork_vm_masks();
    let masks = OVERRIDES.unwrap_or([linux_mask; FORK_VMS]);
    for (fork_vm, mask) in masks.into_iter().enumerate() {
        let schedule = guest_memory_layout::FORK_VM_SCHEDULE as u32 + fork_vm as u32;
        place(schedule, mask);
        issue(calls::SET_QUANTUM + schedule, scheduling_policy::QUANTA[4]);
        reserve_page_pool(schedule);
        create_suspended(schedule, launch_packet_limits::MAIN, false);
        for vcpu_index in 1..guest_memory_layout::FORK_VM_VCPU_COUNT as u32 {
            issue(calls::CREATE_VCPU + schedule, vcpu_index);
            issue(calls::RESUME + schedule, vcpu_index);
        }
        let page_pool_index = match guest_memory_layout::fork_vm_bank(fork_vm) {
            Some(index) => guest_memory_layout::PROCESS_LAYOUTS[index].endpoint_index,
            None if LAUNCH.has_fork_pool()
                && !guest_memory_layout::is_application_fork_vm(fork_vm) =>
            {
                guest_memory_layout::SOCKET_ENDPOINTS
            }
            None => 0,
        };
        grant_reply(
            (page_pool_index
                + guest_memory_layout::fork_vm_endpoint_index(guest_memory_layout::local_fork_vm(
                    fork_vm,
                ))) as u32,
            schedule,
            0,
        );
        issue(calls::RESUME + schedule, 0);
    }
}

fn launch_health(container: ContainerId) -> u32 {
    let address = u32::try_from(EXEC_REQUEST.as_ptr() as usize).expect("manager address");
    let launch = __cpuid_count(container.call_leaf(calls::EXEC_CONTAINER), address);
    assert_eq!(launch.eax, 0);
    launch.ebx
}

impl ResourceManager {
    fn launch() -> Self {
        validate_launch();
        let (counts, linux_mask) = configure_cpus();
        let pending = install_signals(&counts);
        let reader_held = pending == PendingStart::WriterThenReader;
        let (container, main_page_pool) = reserve_application();
        let peer_container = create_auxiliaries(&counts, container, reader_held);
        create_network_vm(&counts);
        let (upstream_container, companion_container) = launch_services(linux_mask);
        create_suspended(1, launch_packet_limits::MAIN, false);
        issue(calls::RESUME + 1, 0);
        if counts[3] != 0 && pending == PendingStart::None {
            issue(calls::RESUME + 3, 0);
        }
        if counts[0] != 0 && !reader_held {
            issue(calls::RESUME, 0);
        }
        start_application(&counts, main_page_pool);
        start_fork_pool(linux_mask);
        // An entrypoint can fork on its first timeslice. Bind every child VM
        // and its reply endpoint before any additional process can run.
        for (_, process) in [upstream_container, companion_container].into_iter().flatten() {
            issue(calls::RESUME + process, 0);
        }
        issue(calls::RESUME + 4, 0);
        // Start the peer only after the primary has installed its wait.
        if LAUNCH.container_start_together || LAUNCH.container_wait_for_peer {
            issue(calls::RESUME + 2, 0);
        }
        let health_pid = (!EXEC_REQUEST.is_empty()).then(|| launch_health(container));
        #[cfg(linux_diagnostic)]
        if !LAUNCH.auxiliary.has_storage_pair() && counts[0] != 0 {
            // Exercise admission on a real provisioned vCPU before the manager parks.
            issue(calls::SUSPEND, 0);
            expect_rejection(calls::RESUME, 1);
            issue(calls::RESUME, 0);
        }
        Self {
            counts,
            container,
            peer_container,
            upstream_container,
            companion_container,
            health_pid,
            stop_application: false,
            pending,
        }
    }

    // Notifications can coalesce. Reconcile dependencies in launch order
    // once per wake, without waiting for any single process to finish.
    fn handle_notification(&mut self) {
        self.check_health();
        self.stop_upstream();
        self.stop_peer();
        self.finish_teardown();
        self.resume_dependents();
        self.rebalance_quanta();
    }

    fn check_health(&mut self) {
        if let Some(pid) = self.health_pid {
            let status =
                __cpuid_count(self.container.call_leaf(calls::CONTAINER_EXEC_STATUS), pid).eax;
            if status != calls::EXEC_RUNNING {
                // Reading completion is independent of the reusable exec VM's exit slot.
                assert!(status <= calls::EXEC_FAULTED);
                self.health_pid = None;
                if guest_memory_layout::PRIVATE_ETHERNET {
                    assert_eq!(status, 0);
                    if self.peer_container.is_some() {
                        issue(calls::RESUME + 2, 0);
                    }
                }
            }
        }
    }

    fn stop_upstream(&mut self) {
        if let Some((owner, process)) = self.upstream_container {
            if __cpuid_count(calls::REMAINING_COUNT + process, 0).eax == 0 {
                let live = __cpuid_count(owner.call_leaf(calls::STOP_CONTAINER), 0).eax;
                // The leader exited, but the service and its reserved fork vCPUs
                // may still be retiring independently.
                let layout = guest_memory_layout::PROCESS_LAYOUTS.first().unwrap();
                let children = layout.fork_vms * guest_memory_layout::FORK_VM_VCPU_COUNT;
                assert!(live <= 1 + children as u32);
                if live == 0 {
                    self.upstream_container = None;
                }
            }
        }
    }

    fn stop_peer(&mut self) {
        if let Some(client) = self.peer_container {
            if self.health_pid.is_none() && __cpuid_count(calls::REMAINING_COUNT + 2, 0).eax == 0 {
                let live = __cpuid_count(client.call_leaf(calls::STOP_CONTAINER), 0).eax;
                let children =
                    guest_memory_layout::PEER_CHILDREN * guest_memory_layout::FORK_VM_VCPU_COUNT;
                assert!(live <= self.counts[3] + children as u32);
                if live == 0 {
                    assert_ne!(__cpuid_count(calls::REMAINING_COUNT + 1, 0).eax, 0);
                    self.peer_container = None;
                    if guest_memory_layout::PAIR_COPY {
                        self.stop_application = true;
                    } else if guest_memory_layout::EXEC_AFTER_LISTEN {
                        assert_ne!(__cpuid_count(calls::REMAINING_COUNT + 4, 0).eax, 0);
                        self.health_pid = Some(launch_health(self.container));
                    }
                }
            }
        }
    }

    fn finish_teardown(&mut self) {
        if self.stop_application {
            self.stop_application =
                __cpuid_count(self.container.call_leaf(calls::STOP_CONTAINER), 0).eax != 0;
        }
        if let Some((owner, process)) = self.companion_container {
            let finished = if guest_memory_layout::PAIR_COPY {
                self.upstream_container.is_none()
            } else {
                __cpuid_count(calls::REMAINING_COUNT + process, 0).eax == 0
            };
            if finished && __cpuid_count(owner.call_leaf(calls::STOP_CONTAINER), 0).eax == 0 {
                self.companion_container = None;
            }
        }
    }

    fn resume_dependents(&mut self) {
        if matches!(self.pending, PendingStart::Writer | PendingStart::WriterThenReader)
            && __cpuid_count(calls::REMAINING_COUNT + 4, 0).eax == 0
            && __cpuid_count(calls::EXIT_STATUS + 4, 0).eax == 0
        {
            issue(calls::RESUME + 3, 0);
            self.pending = if self.pending == PendingStart::WriterThenReader {
                PendingStart::Reader
            } else {
                PendingStart::None
            };
        }
        if self.pending == PendingStart::Reader
            && __cpuid_count(calls::REMAINING_COUNT + 3, 0).eax == 0
        {
            issue(calls::RESUME, 0);
            self.pending = PendingStart::None;
        }
    }

    fn rebalance_quanta(&mut self) {
        // Keep each VM's aggregate time quantum when its provisioned vCPUs retire.
        // Signals can coalesce, so read the current count under each grant.
        for (vm_index, &quantum) in scheduling_policy::QUANTA.iter().enumerate() {
            let left = __cpuid_count(calls::REMAINING_COUNT + vm_index as u32, 0).eax;
            if left > 0 && left < self.counts[vm_index] {
                let ticks = u64::from(quantum) * u64::from(self.counts[vm_index]) / u64::from(left);
                let ticks = ticks.min(u64::from(u32::MAX)) as u32;
                issue(calls::SET_QUANTUM + vm_index as u32, ticks);
            }
        }
    }
}
