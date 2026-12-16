#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Resource manager guest: at boot, sets each VM's CPU affinity, quantum and vCPU count, and installs signal and
// control grants between VMs through monitor calls. The monitor enforces the grants; this guest only chooses them.
use toy_abi::resource_manager_calls;
#[path = "scheduling_policy.rs"]
mod scheduling_policy;
#[allow(dead_code)]
use toy_abi::launch_packet_limits;
use core::arch::x86_64::__cpuid_count;

fn namespace(schedule: u32) -> u32 {
    let handle = __cpuid_count(resource_manager_calls::FIND_NAMESPACE + schedule, 0).eax;
    assert_ne!(handle, u32::MAX);
    handle
}

fn control_grant(schedule: u32, retiring: bool, destination: u32) -> u32 {
    let rights = __cpuid_count(resource_manager_calls::FIND_CONTROL + schedule, 0);
    let handle = if retiring { rights.ebx } else { rights.eax };
    assert_ne!(handle, u32::MAX);
    handle << 8 | destination
}

fn grant_reply(endpoint_index: u32, vm: u32, vcpu_index: u32) -> (u32, u32) {
    let available = __cpuid_count(resource_manager_calls::FIND_RPC_ENDPOINT, endpoint_index);
    assert_ne!(available.eax, u32::MAX);
    assert_eq!(available.ebx, u32::MAX);
    let binding = available.eax << 8 | vcpu_index;
    assert_eq!(__cpuid_count(resource_manager_calls::BIND_REPLY + vm, binding).eax, 0);
    use crate::shared_memory_mappings::guest_memory_layout;
    let (service, base) = if guest_memory_layout::UPSTREAM_SERVICE && endpoint_index >= guest_memory_layout::UPSTREAM_RPC_ENDPOINT_BASE as u32 {
        let (memory_bank_index, layout) = guest_memory_layout::PROCESS_LAYOUTS.iter().enumerate()
            .find(|(_, layout)| layout.local(endpoint_index as usize).is_some()).expect("unallocated reply");
        (guest_memory_layout::ADDITIONAL_SCHEDULE as u32 + 2 * memory_bank_index as u32 + 1,
            layout.endpoint_index)
    } else if guest_memory_layout::PRIVATE_ETHERNET && endpoint_index >= guest_memory_layout::SOCKET_ENDPOINTS as u32 {
        (3, guest_memory_layout::SOCKET_ENDPOINTS)
    } else { (1, 0) };
    let destination = guest_memory_layout::SOCKET_BELL_BASE + endpoint_index - base as u32;
    let reply = __cpuid_count(resource_manager_calls::FIND_RPC_ENDPOINT, endpoint_index).ebx;
    assert_ne!(reply, u32::MAX);
    let grant = reply << 8 | destination;
    assert_eq!(__cpuid_count(resource_manager_calls::GRANT + namespace(service), grant).eax, 0);
    (available.eax, grant)
}

fn create_suspended(vm: u8, argument: u64, parked: bool) {
    let operand = resource_manager_calls::create_operand(vm, u16::try_from(argument).unwrap(), parked);
    let vm = u32::from(vm);
    let create = resource_manager_calls::CREATE_VM + namespace(vm);
    assert_eq!(__cpuid_count(resource_manager_calls::REMAINING_COUNT + vm, 0).eax, 0);
    assert_eq!(__cpuid_count(create, operand).eax, 0);
    #[cfg(linux_diagnostic)]
    assert_eq!(__cpuid_count(create, operand).eax, u32::MAX);
}

fn reserve_bank(vm: u32) -> u32 {
    let memory_bank_index = __cpuid_count(resource_manager_calls::FREE_MEMORY_BANK, 0).eax;
    assert_ne!(memory_bank_index, u32::MAX);
    let ns = namespace(vm);
    #[cfg(linux_diagnostic)]
    assert_eq!(__cpuid_count(resource_manager_calls::CREATE_VM + ns, vm).eax, u32::MAX);
    assert_eq!(__cpuid_count(resource_manager_calls::ASSIGN_MEMORY + ns, memory_bank_index).eax, 0);
    #[cfg(linux_diagnostic)]
    assert_eq!(__cpuid_count(resource_manager_calls::ASSIGN_MEMORY + namespace(4), memory_bank_index).eax, u32::MAX);
    memory_bank_index
}

pub fn run() -> ! {
    let recovery_test = crate::shared_memory_mappings::guest_memory_layout::FILE_RECOVERY_TEST;
    let exec = crate::shared_memory_mappings::guest_memory_layout::EXEC_CHILD;
    let request = include_bytes!(env!("CONTAINER_EXEC_REQUEST"));
    let together = option_env!("CONTAINER_START_TOGETHER") == Some("1");
    let wait_for_peer = option_env!("CONTAINER_WAIT_FOR_PEER") == Some("1");
    assert!(!(together && wait_for_peer));
    assert!(!(together || wait_for_peer) || crate::shared_memory_mappings::guest_memory_layout::PRIVATE_ETHERNET && request.is_empty());
    let after_listen = crate::shared_memory_mappings::guest_memory_layout::EXEC_AFTER_LISTEN;
    assert!(!after_listen || exec && !recovery_test && !request.is_empty());
    let fork_child = crate::shared_memory_mappings::guest_memory_layout::FORK_GROUP_ENABLED;
    let stream_writer = option_env!("LINUX_EXECUTABLE") == Some("dropbearmulti");
    assert!(!(recovery_test || exec) || scheduling_policy::VCPUS[0] > 0);
    assert!(!(recovery_test || stream_writer || fork_child || crate::shared_memory_mappings::guest_memory_layout::PRIVATE_ETHERNET) || scheduling_policy::VCPUS[3] > 0);
    // Cancel before installing capabilities or starting any member. The
    // normal boot below must be able to reclaim the same namespace and bank.
    #[cfg(linux_diagnostic)]
    if crate::shared_memory_mappings::guest_memory_layout::PRIVATE_ETHERNET {
        let token = __cpuid_count(resource_manager_calls::CREATE_CONTAINER, namespace(4)).eax;
        assert_ne!(token, u32::MAX);
        let memory_bank_index = reserve_bank(4);
        assert_eq!(__cpuid_count(resource_manager_calls::STOP_CONTAINER + token, 0).eax, 0);
        assert_eq!(__cpuid_count(resource_manager_calls::FREE_MEMORY_BANK, 0).eax, memory_bank_index);
        assert_eq!(__cpuid_count(resource_manager_calls::STOP_CONTAINER + token, 0).eax, u32::MAX);
    }
    let mut counts = [0; scheduling_policy::QUANTA.len()];
    let mut linux_mask = 0;
    for (vm_index, &quantum) in scheduling_policy::QUANTA.iter().enumerate() {
        let grant = __cpuid_count(resource_manager_calls::CAPACITY + vm_index as u32, 0);
        assert!(grant.eax != u32::MAX && grant.ebx != 0);
        let mask = if option_env!("VM_CPU_MASKS").unwrap_or("").is_empty() {
            grant.ebx
        } else {
            scheduling_policy::MASKS[vm_index]
        };
        assert_eq!(mask & grant.ebx, mask);
        // The file contention and recovery workloads each run a single
        // thread per VM. Other workloads use the configured scheduling policy.
        let count = if vm_index == 4 && recovery_test { 1 } else { grant.eax.min(scheduling_policy::VCPUS[vm_index]) };
        counts[vm_index] = count;
        if vm_index == 4 { linux_mask = mask; }
        for (op, value) in [(resource_manager_calls::SET_AFFINITY, mask), (resource_manager_calls::SET_QUANTUM, quantum)] {
            assert_eq!(__cpuid_count(op + vm_index as u32, value).eax, 0);
        }
    }
    if after_listen || wait_for_peer {
        // Wake the primary client on peer listen, or the health process on primary listen.
        let (service, waiter) = if wait_for_peer { (3, 4) } else { (1, 0) };
        let signal = control_grant(waiter, false, crate::shared_memory_mappings::guest_memory_layout::LISTENER_READY_SIGNAL);
        assert_eq!(__cpuid_count(resource_manager_calls::GRANT + namespace(service), signal).eax, 0);
    }
    let mut writer_held = recovery_test;
    let mut reader_held = recovery_test && !crate::shared_memory_mappings::guest_memory_layout::FILE_LOCK_CONTENTION_TEST;
    if recovery_test && !reader_held {
        let signal = control_grant(0, false, crate::shared_memory_mappings::guest_memory_layout::CONTENTION_READER_SIGNAL);
        assert_eq!(__cpuid_count(resource_manager_calls::GRANT + namespace(1), signal).eax, 0);
    }
    if writer_held {
        let right = control_grant(3, true, crate::shared_memory_mappings::guest_memory_layout::WRITER_RETIRE_HANDLE);
        assert_eq!(__cpuid_count(resource_manager_calls::GRANT + namespace(1), right).eax, 0);
    }
    for vm in [0, 3] {
        if counts[vm as usize] == 0 || recovery_test || vm == 0 && exec || vm == 3 && (stream_writer || fork_child || crate::shared_memory_mappings::guest_memory_layout::PRIVATE_ETHERNET) { continue; }
        // Install wait in the receiver and the matching signal in the network and file service.
        assert_eq!(__cpuid_count(resource_manager_calls::GRANT + namespace(vm), resource_manager_calls::WAIT_HANDLE << 8).eax, 0);
        let signal = control_grant(vm, false, vm);
        assert_eq!(__cpuid_count(resource_manager_calls::GRANT + namespace(1), signal).eax, 0);
    }
    if cfg!(linux_diagnostic) && !recovery_test && !exec && counts[0] != 0 {
        let operand = resource_manager_calls::PAGE_BASE << 8 | 1;
        assert_eq!(__cpuid_count(resource_manager_calls::GRANT + namespace(0), operand).eax, 0);
    }
    let container = __cpuid_count(resource_manager_calls::CREATE_CONTAINER, namespace(4)).eax;
    assert_ne!(container, u32::MAX);
    #[cfg(linux_diagnostic)]
    {
        assert_eq!(__cpuid_count(resource_manager_calls::CREATE_CONTAINER, namespace(4)).eax, u32::MAX);
        assert_eq!(__cpuid_count(resource_manager_calls::ATTACH_PROCESS_VM + container, namespace(4)).eax, u32::MAX);
        assert_eq!(__cpuid_count(resource_manager_calls::ATTACH_PROCESS_VM + container, namespace(2)).eax, u32::MAX);
    }
    let attach = |schedule| {
        assert_eq!(__cpuid_count(resource_manager_calls::ATTACH_PROCESS_VM + container, namespace(schedule)).eax, 0);
    };
    if recovery_test || exec { attach(0); }
    if stream_writer || recovery_test || fork_child { attach(3); }
    for fork_vm in 0..crate::shared_memory_mappings::guest_memory_layout::FORK_VM_COUNT {
        if !crate::shared_memory_mappings::guest_memory_layout::PEER_FORK || crate::shared_memory_mappings::guest_memory_layout::is_application_fork_vm(fork_vm) { attach(crate::shared_memory_mappings::guest_memory_layout::FORK_VM_SCHEDULE as u32 + fork_vm as u32); }
    }
    // Assign each Linux instance a distinct bank before creating any vCPUs.
    // All banks start unowned. A successful transfer consumes the bank handle.
    #[cfg(linux_diagnostic)]
    {
        let ns = namespace(4);
        let memory_bank_index = reserve_bank(4);
        assert_eq!(__cpuid_count(resource_manager_calls::CANCEL_MEMORY + ns, memory_bank_index + 1).eax, u32::MAX);
        assert_eq!(__cpuid_count(resource_manager_calls::CANCEL_MEMORY + ns, memory_bank_index).eax, 0);
        assert_eq!(__cpuid_count(resource_manager_calls::CREATE_VM + ns, 4).eax, u32::MAX);
    }
    if recovery_test || exec { reserve_bank(0); }
    if stream_writer || recovery_test || fork_child { reserve_bank(3); }
    let _main_bank = reserve_bank(4);
    // Establish auxiliary VMs and their reply channels before any service runs.
    if counts[0] != 0 {
        create_suspended(0, if exec { launch_packet_limits::EXEC } else if recovery_test { launch_packet_limits::RECOVERY_CLIENT } else { launch_packet_limits::MAIN }, (recovery_test && !reader_held) || after_listen);
    }
    let mut peer_container = None;
    if crate::shared_memory_mappings::guest_memory_layout::PRIVATE_ETHERNET {
        let client = __cpuid_count(resource_manager_calls::CREATE_CONTAINER, namespace(2)).eax;
        assert!(client != u32::MAX && client != container);
        peer_container = Some(client);
        if crate::shared_memory_mappings::guest_memory_layout::PEER_FORK {
            for fork_vm in 0..crate::shared_memory_mappings::guest_memory_layout::PEER_CHILDREN {
                assert_eq!(__cpuid_count(resource_manager_calls::ATTACH_PROCESS_VM + client, namespace(crate::shared_memory_mappings::guest_memory_layout::FORK_VM_SCHEDULE as u32 + fork_vm as u32)).eax, 0);
            }
        }
        assert_eq!(__cpuid_count(resource_manager_calls::ATTACH_SERVICE_VM + container, namespace(3)).eax, u32::MAX);
        assert_eq!(__cpuid_count(resource_manager_calls::ATTACH_SERVICE_VM + container, namespace(1)).eax, 0);
        assert_eq!(__cpuid_count(resource_manager_calls::ATTACH_SERVICE_VM + client, namespace(3)).eax, 0);
    }
    if counts[3] != 0 {
        let variant = if recovery_test { launch_packet_limits::STORAGE_WRITER } else if stream_writer { launch_packet_limits::STREAM_WRITER } else { launch_packet_limits::MAIN };
        create_suspended(3, variant, false);
    }
    if recovery_test || exec { grant_reply(crate::shared_memory_mappings::guest_memory_layout::exec_thread_endpoint_index(0) as u32, 0, 0); }
    for vcpu_index in 1..crate::shared_memory_mappings::guest_memory_layout::CORE_THREADS { grant_reply(crate::shared_memory_mappings::guest_memory_layout::core_thread_endpoint_index(vcpu_index) as u32, 3, 0); }
    for vcpu_index in 1..crate::shared_memory_mappings::guest_memory_layout::EXEC_THREADS { grant_reply(crate::shared_memory_mappings::guest_memory_layout::exec_thread_endpoint_index(vcpu_index) as u32, 0, 0); }
    if recovery_test || stream_writer || fork_child { grant_reply(crate::shared_memory_mappings::guest_memory_layout::BASE_THREAD_CAPACITY as u32 - 1, 3, 0); }
    if crate::shared_memory_mappings::guest_memory_layout::PRIVATE_ETHERNET {
        assert!((after_listen || together || wait_for_peer) && counts[2] > 0);
        reserve_bank(2);
        create_suspended(2, launch_packet_limits::EXEC, false);
        let dedicated = if crate::shared_memory_mappings::guest_memory_layout::PEER_FORK { 1 } else { crate::shared_memory_mappings::guest_memory_layout::PEER_THREAD_CAPACITY };
        for vcpu_index in 0..dedicated {
            grant_reply((crate::shared_memory_mappings::guest_memory_layout::SOCKET_ENDPOINTS + vcpu_index) as u32, 2, 0);
        }
    } else if counts[2] != 0 {
        let device = __cpuid_count(resource_manager_calls::FIND_DEVICE + namespace(2), 0).eax;
        assert_ne!(device, u32::MAX);
        #[cfg(linux_diagnostic)]
        assert_eq!(__cpuid_count(resource_manager_calls::ASSIGN_DEVICE + namespace(2), device).eax, u32::MAX);
        create_suspended(2, launch_packet_limits::MAIN, false);
        #[cfg(linux_diagnostic)]
        assert_eq!(__cpuid_count(resource_manager_calls::SET_AFFINITY + 2, 1).eax, u32::MAX);
        #[cfg(linux_diagnostic)]
        assert_eq!(__cpuid_count(resource_manager_calls::ASSIGN_DEVICE + namespace(0), device).eax, u32::MAX);
        assert_eq!(__cpuid_count(resource_manager_calls::ASSIGN_DEVICE + namespace(2), device).eax, 0);
        assert_eq!(__cpuid_count(resource_manager_calls::RESUME + 2, 0).eax, 0);
    }
    let mut upstream_container = None;
    let mut companion_container = None;
    let mut stop_application = false;
    for (memory_bank_index, layout) in crate::shared_memory_mappings::guest_memory_layout::PROCESS_LAYOUTS.iter().enumerate() {
        use crate::shared_memory_mappings::guest_memory_layout;
        let process = guest_memory_layout::ADDITIONAL_SCHEDULE as u32 + 2 * memory_bank_index as u32;
        let service = process + 1;
        for (schedule, quantum) in [(process, scheduling_policy::QUANTA[4]), (service, scheduling_policy::QUANTA[1])] {
            assert_eq!(__cpuid_count(resource_manager_calls::SET_AFFINITY + schedule, linux_mask).eax, 0);
            assert_eq!(__cpuid_count(resource_manager_calls::SET_QUANTUM + schedule, quantum).eax, 0);
        }
        let owner = __cpuid_count(resource_manager_calls::CREATE_CONTAINER, namespace(process)).eax;
        assert_ne!(owner, u32::MAX);
        for fork_vm in layout.first_fork_vm..layout.first_fork_vm + layout.fork_vms {
            let schedule = (guest_memory_layout::FORK_VM_SCHEDULE + fork_vm) as u32;
            assert_eq!(__cpuid_count(resource_manager_calls::ATTACH_PROCESS_VM + owner, namespace(schedule)).eax, 0);
        }
        if memory_bank_index == 0 {
            upstream_container = Some((owner, process));
        } else {
            companion_container = Some((owner, process));
            let (service, client) = if guest_memory_layout::PAIR_COPY { (service, process - 2) } else { (1, process) };
            let signal = control_grant(client, false, guest_memory_layout::LISTENER_READY_SIGNAL);
            assert_eq!(__cpuid_count(resource_manager_calls::GRANT + namespace(service), signal).eax, 0);
        }
        assert_eq!(__cpuid_count(resource_manager_calls::ATTACH_SERVICE_VM + owner, namespace(service)).eax, 0);
        reserve_bank(process);
        create_suspended(service as u8, launch_packet_limits::MAIN, false);
        let replica = memory_bank_index == 1 && guest_memory_layout::PAIR_COPY;
        let parked = if memory_bank_index == 0 { guest_memory_layout::PAIR_COPY } else { guest_memory_layout::LOOPBACK_SERVICE };
        create_suspended(process as u8, if replica { launch_packet_limits::MAIN } else { launch_packet_limits::EXEC }, parked);
        for vcpu_index in 0..if layout.fork_vms == 0 { layout.threads } else { 1 } {
            grant_reply((layout.endpoint_index + vcpu_index) as u32, process, 0);
        }
        assert_eq!(__cpuid_count(resource_manager_calls::RESUME + service, 0).eax, 0);
        assert_eq!(__cpuid_count(resource_manager_calls::RESUME + process, 0).eax, 0);
    }
    create_suspended(1, launch_packet_limits::MAIN, false);
    assert_eq!(__cpuid_count(resource_manager_calls::RESUME + 1, 0).eax, 0);
    if counts[3] != 0 && !writer_held { assert_eq!(__cpuid_count(resource_manager_calls::RESUME + 3, 0).eax, 0); }
    if counts[0] != 0 && !reader_held {
        assert_eq!(__cpuid_count(resource_manager_calls::RESUME, 0).eax, 0);
    }
    if option_env!("LINUX_EXECUTABLE") == Some("mawk") {
        // The packaged awk workload gets 8 MiB for brk, mmap and its shared libraries.
        assert_eq!(__cpuid_count(resource_manager_calls::SET_HEAP_PAGES + namespace(4), 2048).eax, 0);
    }
    create_suspended(4, launch_packet_limits::MAIN, wait_for_peer);
    #[cfg(linux_diagnostic)]
    assert_eq!(__cpuid_count(resource_manager_calls::CANCEL_MEMORY + namespace(4), _main_bank).eax, u32::MAX);
    #[cfg(linux_diagnostic)]
    assert_eq!(__cpuid_count(resource_manager_calls::SET_HEAP_PAGES + namespace(4), 0).eax, u32::MAX);
    let (_endpoint_index, _grant) = grant_reply(0, 4, 0);
    #[cfg(linux_diagnostic)]
    {
        // Slot zero is suspended until these initial bindings are complete.
        let unbind = resource_manager_calls::UNBIND_REPLY + _endpoint_index;
        assert_eq!(__cpuid_count(unbind, 0).eax, u32::MAX);
        assert_eq!(__cpuid_count(resource_manager_calls::REVOKE + namespace(1), _grant).eax, 0);
        assert_eq!(__cpuid_count(unbind, 0).eax, 0);
        grant_reply(0, 4, 0);
    }
    for vcpu_index in (1..counts[4]).rev() {
        assert_eq!(__cpuid_count(resource_manager_calls::CREATE_VCPU + 4, vcpu_index).eax, 0);
        #[cfg(linux_diagnostic)]
        assert_eq!(__cpuid_count(resource_manager_calls::CREATE_VCPU + 4, vcpu_index).eax, u32::MAX);
        grant_reply(crate::shared_memory_mappings::guest_memory_layout::application_thread_endpoint_index(vcpu_index as usize) as u32, 4, vcpu_index);
        assert_eq!(__cpuid_count(resource_manager_calls::RESUME + 4, vcpu_index).eax, 0);
    }
    const FORK_VMS: usize = crate::shared_memory_mappings::guest_memory_layout::FORK_VM_COUNT;
    const OVERRIDES: Option<[u32; FORK_VMS]> = scheduling_policy::fork_vm_masks();
    let masks = OVERRIDES.unwrap_or([linux_mask; FORK_VMS]);
    for (fork_vm, mask) in masks.into_iter().enumerate() {
        let schedule = crate::shared_memory_mappings::guest_memory_layout::FORK_VM_SCHEDULE as u32 + fork_vm as u32;
        assert_eq!(__cpuid_count(resource_manager_calls::SET_AFFINITY + schedule, mask).eax, 0);
        assert_eq!(__cpuid_count(resource_manager_calls::SET_QUANTUM + schedule, scheduling_policy::QUANTA[4]).eax, 0);
        reserve_bank(schedule);
        create_suspended(schedule as u8, launch_packet_limits::MAIN, false);
        for vcpu_index in 1..crate::shared_memory_mappings::guest_memory_layout::FORK_VM_VCPU_COUNT as u32 {
            assert_eq!(__cpuid_count(resource_manager_calls::CREATE_VCPU + schedule, vcpu_index).eax, 0);
            assert_eq!(__cpuid_count(resource_manager_calls::RESUME + schedule, vcpu_index).eax, 0);
        }
        use crate::shared_memory_mappings::guest_memory_layout;
        let memory_bank_index = match guest_memory_layout::fork_vm_bank(fork_vm) {
            Some(index) => guest_memory_layout::PROCESS_LAYOUTS[index].endpoint_index,
            None if guest_memory_layout::PEER_FORK && !guest_memory_layout::is_application_fork_vm(fork_vm) => guest_memory_layout::SOCKET_ENDPOINTS,
            None => 0,
        };
        grant_reply((memory_bank_index + guest_memory_layout::fork_vm_endpoint_index(guest_memory_layout::local_fork_vm(fork_vm))) as u32, schedule, 0);
        assert_eq!(__cpuid_count(resource_manager_calls::RESUME + schedule, 0).eax, 0);
    }
    assert_eq!(__cpuid_count(resource_manager_calls::RESUME + 4, 0).eax, 0);
    // Start the peer only after the primary has installed its wait.
    if together || wait_for_peer { assert_eq!(__cpuid_count(resource_manager_calls::RESUME + 2, 0).eax, 0); }
    let launch_health = || {
        let address = u32::try_from(request.as_ptr() as usize).expect("manager address");
        let launch = __cpuid_count(resource_manager_calls::EXEC_CONTAINER + container, address);
        assert_eq!(launch.eax, 0);
        launch.ebx
    };
    let mut health_pid = (!request.is_empty()).then(launch_health);
    #[cfg(linux_diagnostic)]
    if !recovery_test && counts[0] != 0 {
        // Exercise admission on a real provisioned vCPU before the manager parks.
        assert_eq!(__cpuid_count(resource_manager_calls::SUSPEND, 0).eax, 0);
        assert_eq!(__cpuid_count(resource_manager_calls::RESUME, 1).eax, u32::MAX);
        assert_eq!(__cpuid_count(resource_manager_calls::RESUME, 0).eax, 0);
    }
    loop {
        assert_eq!(__cpuid_count(resource_manager_calls::WAIT + resource_manager_calls::WAIT_HANDLE, 0).eax, 0);
        if let Some(pid) = health_pid {
            let status = __cpuid_count(resource_manager_calls::CONTAINER_EXEC_STATUS + container, pid).eax;
            if status != resource_manager_calls::EXEC_RUNNING {
                // Reading completion is independent of the reusable exec VM's exit slot.
                assert!(status <= resource_manager_calls::EXEC_FAULTED);
                health_pid = None;
                if crate::shared_memory_mappings::guest_memory_layout::PRIVATE_ETHERNET {
                    assert_eq!(status, 0);
                    if peer_container.is_some() { assert_eq!(__cpuid_count(resource_manager_calls::RESUME + 2, 0).eax, 0); }
                }
            }
        }
        if let Some((owner, process)) = upstream_container {
            if __cpuid_count(resource_manager_calls::REMAINING_COUNT + process, 0).eax == 0 {
                let live = __cpuid_count(resource_manager_calls::STOP_CONTAINER + owner, 0).eax;
                assert!(live <= 1);
                if live == 0 { upstream_container = None; }
            }
        }
        if let Some(client) = peer_container {
            if health_pid.is_none() && __cpuid_count(resource_manager_calls::REMAINING_COUNT + 2, 0).eax == 0 {
                let live = __cpuid_count(resource_manager_calls::STOP_CONTAINER + client, 0).eax;
                let children = crate::shared_memory_mappings::guest_memory_layout::PEER_CHILDREN * crate::shared_memory_mappings::guest_memory_layout::FORK_VM_VCPU_COUNT;
                assert!(live <= counts[3] + children as u32);
                if live == 0 {
                    assert_ne!(__cpuid_count(resource_manager_calls::REMAINING_COUNT + 1, 0).eax, 0);
                    peer_container = None;
                    if crate::shared_memory_mappings::guest_memory_layout::PAIR_COPY {
                        stop_application = true;
                    } else if after_listen {
                        assert_ne!(__cpuid_count(resource_manager_calls::REMAINING_COUNT + 4, 0).eax, 0);
                        health_pid = Some(launch_health());
                    }
                }
            }
        }
        if stop_application {
            stop_application = __cpuid_count(resource_manager_calls::STOP_CONTAINER + container, 0).eax != 0;
        }
        if let Some((owner, process)) = companion_container {
            let finished = if crate::shared_memory_mappings::guest_memory_layout::PAIR_COPY { upstream_container.is_none() }
                else { __cpuid_count(resource_manager_calls::REMAINING_COUNT + process, 0).eax == 0 };
            if finished && __cpuid_count(resource_manager_calls::STOP_CONTAINER + owner, 0).eax == 0 {
                companion_container = None;
            }
        }
        if writer_held && __cpuid_count(resource_manager_calls::REMAINING_COUNT + 4, 0).eax == 0
            && __cpuid_count(resource_manager_calls::EXIT_STATUS + 4, 0).eax == 0 {
            assert_eq!(__cpuid_count(resource_manager_calls::RESUME + 3, 0).eax, 0);
            writer_held = false;
        }
        if reader_held && !writer_held && __cpuid_count(resource_manager_calls::REMAINING_COUNT + 3, 0).eax == 0 {
            assert_eq!(__cpuid_count(resource_manager_calls::RESUME, 0).eax, 0);
            reader_held = false;
        }
        // Keep each VM's aggregate time quantum when its provisioned vCPUs retire.
        // Signals can coalesce, so read the current count under each grant.
        for (vm_index, &quantum) in scheduling_policy::QUANTA.iter().enumerate() {
            let left = __cpuid_count(resource_manager_calls::REMAINING_COUNT + vm_index as u32, 0).eax;
            if left > 0 && left < counts[vm_index] {
                let ticks = u64::from(quantum) * u64::from(counts[vm_index]) / u64::from(left);
                let ticks = ticks.min(u64::from(u32::MAX)) as u32;
                assert_eq!(__cpuid_count(resource_manager_calls::SET_QUANTUM + vm_index as u32, ticks).eax, 0);
            }
        }
    }
}
