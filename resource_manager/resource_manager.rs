#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
#[path = "../monitor/resource_manager_calls.rs"]
mod abi;
#[path = "scheduling_policy.rs"]
mod scheduling_policy;
#[allow(dead_code)]
#[path = "../linux_shim/launch_packet_limits.rs"]
mod boot;
use core::arch::x86_64::__cpuid_count;

fn namespace(schedule: u32) -> u32 {
    let handle = __cpuid_count(abi::FIND_NAMESPACE + schedule, 0).eax;
    assert_ne!(handle, u32::MAX);
    handle
}

fn control_grant(schedule: u32, retiring: bool, destination: u32) -> u32 {
    let rights = __cpuid_count(abi::FIND_CONTROL + schedule, 0);
    let handle = if retiring { rights.ebx } else { rights.eax };
    assert_ne!(handle, u32::MAX);
    handle << 8 | destination
}

fn grant_reply(mailbox: u32, vm: u32, slot: u32) -> (u32, u32) {
    let available = __cpuid_count(abi::FIND_MAILBOX, mailbox);
    assert_ne!(available.eax, u32::MAX);
    assert_eq!(available.ebx, u32::MAX);
    let binding = available.eax << 8 | slot;
    assert_eq!(__cpuid_count(abi::BIND_REPLY + vm, binding).eax, 0);
    use crate::mappings::channel;
    let (service, base) = if channel::SECOND_SERVICE && mailbox >= channel::SECOND_MAILBOX_BASE as u32 {
        let (bank, layout) = channel::PROCESS_SLOTS.iter().enumerate()
            .find(|(_, layout)| layout.local(mailbox as usize).is_some()).expect("unallocated reply");
        (channel::ADDITIONAL_SCHEDULE as u32 + 2 * bank as u32 + 1,
            layout.mailbox)
    } else if channel::PRIVATE_ETHERNET && mailbox >= channel::SOCKET_ENDPOINTS as u32 {
        (3, channel::SOCKET_ENDPOINTS)
    } else { (1, 0) };
    let destination = channel::SOCKET_BELL_BASE + mailbox - base as u32;
    let reply = __cpuid_count(abi::FIND_MAILBOX, mailbox).ebx;
    assert_ne!(reply, u32::MAX);
    let grant = reply << 8 | destination;
    assert_eq!(__cpuid_count(abi::GRANT + namespace(service), grant).eax, 0);
    (available.eax, grant)
}

fn create_suspended(vm: u8, argument: u64, parked: bool) {
    let operand = abi::create_operand(vm, u16::try_from(argument).unwrap(), parked);
    let vm = u32::from(vm);
    let create = abi::CREATE_VM + namespace(vm);
    assert_eq!(__cpuid_count(abi::REMAINING_COUNT + vm, 0).eax, 0);
    assert_eq!(__cpuid_count(create, operand).eax, 0);
    #[cfg(linux_diagnostic)]
    assert_eq!(__cpuid_count(create, operand).eax, u32::MAX);
}

fn reserve_bank(vm: u32) -> u32 {
    let bank = __cpuid_count(abi::FREE_MEMORY_BANK, 0).eax;
    assert_ne!(bank, u32::MAX);
    let ns = namespace(vm);
    #[cfg(linux_diagnostic)]
    assert_eq!(__cpuid_count(abi::CREATE_VM + ns, vm).eax, u32::MAX);
    assert_eq!(__cpuid_count(abi::ASSIGN_MEMORY + ns, bank).eax, 0);
    #[cfg(linux_diagnostic)]
    assert_eq!(__cpuid_count(abi::ASSIGN_MEMORY + namespace(4), bank).eax, u32::MAX);
    bank
}

pub fn run() -> ! {
    let sql_test = crate::mappings::channel::SQL_RECOVERY_TEST;
    let exec = crate::mappings::channel::EXEC_CHILD;
    let request = include_bytes!(env!("CONTAINER_EXEC_REQUEST"));
    let together = option_env!("CONTAINER_START_TOGETHER") == Some("1");
    let wait_for_peer = option_env!("CONTAINER_WAIT_FOR_PEER") == Some("1");
    assert!(!(together && wait_for_peer));
    assert!(!(together || wait_for_peer) || crate::mappings::channel::PRIVATE_ETHERNET && request.is_empty());
    let after_listen = crate::mappings::channel::EXEC_AFTER_LISTEN;
    assert!(!after_listen || exec && !sql_test && !request.is_empty());
    let fork_child = crate::mappings::channel::PREFORK;
    let shell = option_env!("LINUX_EXECUTABLE") == Some("dropbearmulti");
    assert!(!(sql_test || exec) || scheduling_policy::VCPUS[0] > 0);
    assert!(!(sql_test || shell || fork_child || crate::mappings::channel::PRIVATE_ETHERNET) || scheduling_policy::VCPUS[3] > 0);
    // Cancel before installing capabilities or starting any member. The
    // normal boot below must be able to reclaim the same namespace and bank.
    #[cfg(linux_diagnostic)]
    if crate::mappings::channel::PRIVATE_ETHERNET {
        let token = __cpuid_count(abi::CREATE_CONTAINER, namespace(4)).eax;
        assert_ne!(token, u32::MAX);
        let bank = reserve_bank(4);
        assert_eq!(__cpuid_count(abi::STOP_CONTAINER + token, 0).eax, 0);
        assert_eq!(__cpuid_count(abi::FREE_MEMORY_BANK, 0).eax, bank);
        assert_eq!(__cpuid_count(abi::STOP_CONTAINER + token, 0).eax, u32::MAX);
    }
    let mut counts = [0; scheduling_policy::QUANTA.len()];
    let mut linux_mask = 0;
    for (slot, &quantum) in scheduling_policy::QUANTA.iter().enumerate() {
        let grant = __cpuid_count(abi::CAPACITY + slot as u32, 0);
        assert!(grant.eax != u32::MAX && grant.ebx != 0);
        let mask = if option_env!("VM_CPU_MASKS").unwrap_or("").is_empty() {
            grant.ebx
        } else {
            scheduling_policy::MASKS[slot]
        };
        assert_eq!(mask & grant.ebx, mask);
        // The SQLite contention and recovery workloads each run a single
        // thread per VM. Other workloads use the configured scheduling policy.
        let count = if slot == 4 && sql_test { 1 } else { grant.eax.min(scheduling_policy::VCPUS[slot]) };
        counts[slot] = count;
        if slot == 4 { linux_mask = mask; }
        for (op, value) in [(abi::SET_AFFINITY, mask), (abi::SET_QUANTUM, quantum)] {
            assert_eq!(__cpuid_count(op + slot as u32, value).eax, 0);
        }
    }
    if after_listen || wait_for_peer {
        // Wake the primary client on peer listen, or the health process on primary listen.
        let (service, waiter) = if wait_for_peer { (3, 4) } else { (1, 0) };
        let signal = control_grant(waiter, false, crate::mappings::channel::LISTENER_READY_SIGNAL);
        assert_eq!(__cpuid_count(abi::GRANT + namespace(service), signal).eax, 0);
    }
    let mut writer_held = sql_test;
    let mut reader_held = sql_test && option_env!("LINUX_MODE") == Some("sqlite-file");
    if sql_test && !reader_held {
        let signal = control_grant(0, false, crate::mappings::channel::CONTENTION_READER_SIGNAL);
        assert_eq!(__cpuid_count(abi::GRANT + namespace(1), signal).eax, 0);
    }
    if writer_held {
        let right = control_grant(3, true, crate::mappings::channel::WRITER_RETIRE_HANDLE);
        assert_eq!(__cpuid_count(abi::GRANT + namespace(1), right).eax, 0);
    }
    for vm in [0, 3] {
        if counts[vm as usize] == 0 || sql_test || vm == 0 && exec || vm == 3 && (shell || fork_child || crate::mappings::channel::PRIVATE_ETHERNET) { continue; }
        // Install wait in the receiver and the matching signal in the network and file service.
        assert_eq!(__cpuid_count(abi::GRANT + namespace(vm), abi::WAIT_SLOT << 8).eax, 0);
        let signal = control_grant(vm, false, vm);
        assert_eq!(__cpuid_count(abi::GRANT + namespace(1), signal).eax, 0);
    }
    if cfg!(linux_diagnostic) && !sql_test && !exec && counts[0] != 0 {
        let operand = abi::PAGE_BASE << 8 | 1;
        assert_eq!(__cpuid_count(abi::GRANT + namespace(0), operand).eax, 0);
    }
    let container = __cpuid_count(abi::CREATE_CONTAINER, namespace(4)).eax;
    assert_ne!(container, u32::MAX);
    #[cfg(linux_diagnostic)]
    {
        assert_eq!(__cpuid_count(abi::CREATE_CONTAINER, namespace(4)).eax, u32::MAX);
        assert_eq!(__cpuid_count(abi::ATTACH_PROCESS_VM + container, namespace(4)).eax, u32::MAX);
        assert_eq!(__cpuid_count(abi::ATTACH_PROCESS_VM + container, namespace(2)).eax, u32::MAX);
    }
    let attach = |schedule| {
        assert_eq!(__cpuid_count(abi::ATTACH_PROCESS_VM + container, namespace(schedule)).eax, 0);
    };
    if sql_test || exec { attach(0); }
    if shell || sql_test || fork_child { attach(3); }
    for worker in 0..crate::mappings::channel::WORKER_VMS {
        if !crate::mappings::channel::PEER_FORK || crate::mappings::channel::primary_worker(worker) { attach(crate::mappings::channel::WORKER_SCHEDULE as u32 + worker as u32); }
    }
    // Assign each Linux instance a distinct bank before creating any vCPUs.
    // All banks start unowned. A successful transfer consumes the bank handle.
    #[cfg(linux_diagnostic)]
    {
        let ns = namespace(4);
        let bank = reserve_bank(4);
        assert_eq!(__cpuid_count(abi::CANCEL_MEMORY + ns, bank + 1).eax, u32::MAX);
        assert_eq!(__cpuid_count(abi::CANCEL_MEMORY + ns, bank).eax, 0);
        assert_eq!(__cpuid_count(abi::CREATE_VM + ns, 4).eax, u32::MAX);
    }
    if sql_test || exec { reserve_bank(0); }
    if shell || sql_test || fork_child { reserve_bank(3); }
    let _main_bank = reserve_bank(4);
    // Establish auxiliary VMs and their reply channels before any service runs.
    if counts[0] != 0 {
        create_suspended(0, if exec { boot::EXEC } else if sql_test { boot::SQL_RECOVERY } else { boot::MAIN }, (sql_test && !reader_held) || after_listen);
    }
    let mut peer_container = None;
    if crate::mappings::channel::PRIVATE_ETHERNET {
        let client = __cpuid_count(abi::CREATE_CONTAINER, namespace(2)).eax;
        assert!(client != u32::MAX && client != container);
        peer_container = Some(client);
        if crate::mappings::channel::PEER_FORK {
            for worker in 0..crate::mappings::channel::PEER_CHILDREN {
                assert_eq!(__cpuid_count(abi::ATTACH_PROCESS_VM + client, namespace(crate::mappings::channel::WORKER_SCHEDULE as u32 + worker as u32)).eax, 0);
            }
        }
        assert_eq!(__cpuid_count(abi::ATTACH_SERVICE_VM + container, namespace(3)).eax, u32::MAX);
        assert_eq!(__cpuid_count(abi::ATTACH_SERVICE_VM + container, namespace(1)).eax, 0);
        assert_eq!(__cpuid_count(abi::ATTACH_SERVICE_VM + client, namespace(3)).eax, 0);
    }
    if counts[3] != 0 {
        let variant = if sql_test { boot::SQL_WRITER } else if shell { boot::SHELL } else { boot::MAIN };
        create_suspended(3, variant, false);
    }
    if sql_test || exec { grant_reply(crate::mappings::channel::exec_thread_mailbox(0) as u32, 0, 0); }
    for slot in 1..crate::mappings::channel::CORE_THREADS { grant_reply(crate::mappings::channel::core_thread_mailbox(slot) as u32, 3, 0); }
    for slot in 1..crate::mappings::channel::EXEC_THREADS { grant_reply(crate::mappings::channel::exec_thread_mailbox(slot) as u32, 0, 0); }
    if sql_test || shell || fork_child { grant_reply(crate::mappings::channel::THREAD_SLOTS as u32 - 1, 3, 0); }
    if crate::mappings::channel::PRIVATE_ETHERNET {
        assert!((after_listen || together || wait_for_peer) && counts[2] > 0);
        reserve_bank(2);
        create_suspended(2, boot::EXEC, false);
        let dedicated = if crate::mappings::channel::PEER_FORK { 1 } else { crate::mappings::channel::PEER_THREAD_SLOTS };
        for slot in 0..dedicated {
            grant_reply((crate::mappings::channel::SOCKET_ENDPOINTS + slot) as u32, 2, 0);
        }
    } else if counts[2] != 0 {
        let device = __cpuid_count(abi::FIND_DEVICE + namespace(2), 0).eax;
        assert_ne!(device, u32::MAX);
        #[cfg(linux_diagnostic)]
        assert_eq!(__cpuid_count(abi::ASSIGN_DEVICE + namespace(2), device).eax, u32::MAX);
        create_suspended(2, boot::MAIN, false);
        #[cfg(linux_diagnostic)]
        assert_eq!(__cpuid_count(abi::SET_AFFINITY + 2, 1).eax, u32::MAX);
        #[cfg(linux_diagnostic)]
        assert_eq!(__cpuid_count(abi::ASSIGN_DEVICE + namespace(0), device).eax, u32::MAX);
        assert_eq!(__cpuid_count(abi::ASSIGN_DEVICE + namespace(2), device).eax, 0);
        assert_eq!(__cpuid_count(abi::RESUME + 2, 0).eax, 0);
    }
    let mut second_container = None;
    let mut fourth_container = None;
    let mut stop_primary = false;
    for (bank, layout) in crate::mappings::channel::PROCESS_SLOTS.iter().enumerate() {
        use crate::mappings::channel;
        let process = channel::ADDITIONAL_SCHEDULE as u32 + 2 * bank as u32;
        let kernel = process + 1;
        for (schedule, quantum) in [(process, scheduling_policy::QUANTA[4]), (kernel, scheduling_policy::QUANTA[1])] {
            assert_eq!(__cpuid_count(abi::SET_AFFINITY + schedule, linux_mask).eax, 0);
            assert_eq!(__cpuid_count(abi::SET_QUANTUM + schedule, quantum).eax, 0);
        }
        let owner = __cpuid_count(abi::CREATE_CONTAINER, namespace(process)).eax;
        assert_ne!(owner, u32::MAX);
        for worker in layout.first_worker..layout.first_worker + layout.workers {
            let schedule = (channel::WORKER_SCHEDULE + worker) as u32;
            assert_eq!(__cpuid_count(abi::ATTACH_PROCESS_VM + owner, namespace(schedule)).eax, 0);
        }
        if bank == 0 {
            second_container = Some((owner, process));
        } else {
            fourth_container = Some((owner, process));
            let (service, client) = if channel::PAIR_COPY { (kernel, process - 2) } else { (1, process) };
            let signal = control_grant(client, false, channel::LISTENER_READY_SIGNAL);
            assert_eq!(__cpuid_count(abi::GRANT + namespace(service), signal).eax, 0);
        }
        assert_eq!(__cpuid_count(abi::ATTACH_SERVICE_VM + owner, namespace(kernel)).eax, 0);
        reserve_bank(process);
        create_suspended(kernel as u8, boot::MAIN, false);
        let replica = bank == 1 && channel::PAIR_COPY;
        let parked = if bank == 0 { channel::PAIR_COPY } else { channel::LOOPBACK_SERVICE };
        create_suspended(process as u8, if replica { boot::MAIN } else { boot::EXEC }, parked);
        for slot in 0..if layout.workers == 0 { layout.threads } else { 1 } {
            grant_reply((layout.mailbox + slot) as u32, process, 0);
        }
        assert_eq!(__cpuid_count(abi::RESUME + kernel, 0).eax, 0);
        assert_eq!(__cpuid_count(abi::RESUME + process, 0).eax, 0);
    }
    create_suspended(1, boot::MAIN, false);
    assert_eq!(__cpuid_count(abi::RESUME + 1, 0).eax, 0);
    if counts[3] != 0 && !writer_held { assert_eq!(__cpuid_count(abi::RESUME + 3, 0).eax, 0); }
    if counts[0] != 0 && !reader_held {
        assert_eq!(__cpuid_count(abi::RESUME, 0).eax, 0);
    }
    if option_env!("LINUX_EXECUTABLE") == Some("mawk") {
        // The packaged awk workload gets 8 MiB for brk, mmap and its shared libraries.
        assert_eq!(__cpuid_count(abi::SET_HEAP_PAGES + namespace(4), 2048).eax, 0);
    }
    create_suspended(4, boot::MAIN, wait_for_peer);
    #[cfg(linux_diagnostic)]
    assert_eq!(__cpuid_count(abi::CANCEL_MEMORY + namespace(4), _main_bank).eax, u32::MAX);
    #[cfg(linux_diagnostic)]
    assert_eq!(__cpuid_count(abi::SET_HEAP_PAGES + namespace(4), 0).eax, u32::MAX);
    let (_mailbox, _grant) = grant_reply(0, 4, 0);
    #[cfg(linux_diagnostic)]
    {
        // Slot zero is suspended until these initial bindings are complete.
        let unbind = abi::UNBIND_REPLY + _mailbox;
        assert_eq!(__cpuid_count(unbind, 0).eax, u32::MAX);
        assert_eq!(__cpuid_count(abi::REVOKE + namespace(1), _grant).eax, 0);
        assert_eq!(__cpuid_count(unbind, 0).eax, 0);
        grant_reply(0, 4, 0);
    }
    for slot in (1..counts[4]).rev() {
        assert_eq!(__cpuid_count(abi::CREATE_VCPU + 4, slot).eax, 0);
        #[cfg(linux_diagnostic)]
        assert_eq!(__cpuid_count(abi::CREATE_VCPU + 4, slot).eax, u32::MAX);
        grant_reply(crate::mappings::channel::primary_thread_mailbox(slot as usize) as u32, 4, slot);
        assert_eq!(__cpuid_count(abi::RESUME + 4, slot).eax, 0);
    }
    const WORKERS: usize = crate::mappings::channel::WORKER_VMS;
    const OVERRIDES: Option<[u32; WORKERS]> = scheduling_policy::worker_masks();
    let masks = OVERRIDES.unwrap_or([linux_mask; WORKERS]);
    for (worker, mask) in masks.into_iter().enumerate() {
        let schedule = crate::mappings::channel::WORKER_SCHEDULE as u32 + worker as u32;
        assert_eq!(__cpuid_count(abi::SET_AFFINITY + schedule, mask).eax, 0);
        assert_eq!(__cpuid_count(abi::SET_QUANTUM + schedule, scheduling_policy::QUANTA[4]).eax, 0);
        reserve_bank(schedule);
        create_suspended(schedule as u8, boot::MAIN, false);
        for lane in 1..crate::mappings::channel::WORKER_VCPUS as u32 {
            assert_eq!(__cpuid_count(abi::CREATE_VCPU + schedule, lane).eax, 0);
            assert_eq!(__cpuid_count(abi::RESUME + schedule, lane).eax, 0);
        }
        use crate::mappings::channel;
        let bank = match channel::worker_bank(worker) {
            Some(index) => channel::PROCESS_SLOTS[index].mailbox,
            None if channel::PEER_FORK && !channel::primary_worker(worker) => channel::SOCKET_ENDPOINTS,
            None => 0,
        };
        grant_reply((bank + channel::worker_mailbox(channel::local_worker(worker))) as u32, schedule, 0);
        assert_eq!(__cpuid_count(abi::RESUME + schedule, 0).eax, 0);
    }
    assert_eq!(__cpuid_count(abi::RESUME + 4, 0).eax, 0);
    // Start the peer only after the primary has installed its wait.
    if together || wait_for_peer { assert_eq!(__cpuid_count(abi::RESUME + 2, 0).eax, 0); }
    let launch_health = || {
        let address = u32::try_from(request.as_ptr() as usize).expect("manager address");
        let launch = __cpuid_count(abi::EXEC_CONTAINER + container, address);
        assert_eq!(launch.eax, 0);
        launch.ebx
    };
    let mut health_pid = (!request.is_empty()).then(launch_health);
    #[cfg(linux_diagnostic)]
    if !sql_test && counts[0] != 0 {
        // Exercise admission on a real provisioned vCPU before the manager parks.
        assert_eq!(__cpuid_count(abi::SUSPEND, 0).eax, 0);
        assert_eq!(__cpuid_count(abi::RESUME, 1).eax, u32::MAX);
        assert_eq!(__cpuid_count(abi::RESUME, 0).eax, 0);
    }
    loop {
        assert_eq!(__cpuid_count(abi::WAIT + abi::WAIT_SLOT, 0).eax, 0);
        if let Some(pid) = health_pid {
            let status = __cpuid_count(abi::CONTAINER_EXEC_STATUS + container, pid).eax;
            if status != abi::EXEC_RUNNING {
                // Reading completion is independent of the reusable exec VM's exit slot.
                assert!(status <= abi::EXEC_FAULTED);
                health_pid = None;
                if crate::mappings::channel::PRIVATE_ETHERNET {
                    assert_eq!(status, 0);
                    if peer_container.is_some() { assert_eq!(__cpuid_count(abi::RESUME + 2, 0).eax, 0); }
                }
            }
        }
        if let Some((owner, process)) = second_container {
            if __cpuid_count(abi::REMAINING_COUNT + process, 0).eax == 0 {
                let live = __cpuid_count(abi::STOP_CONTAINER + owner, 0).eax;
                assert!(live <= 1);
                if live == 0 { second_container = None; }
            }
        }
        if let Some(client) = peer_container {
            if health_pid.is_none() && __cpuid_count(abi::REMAINING_COUNT + 2, 0).eax == 0 {
                let live = __cpuid_count(abi::STOP_CONTAINER + client, 0).eax;
                let children = crate::mappings::channel::PEER_CHILDREN * crate::mappings::channel::WORKER_VCPUS;
                assert!(live <= counts[3] + children as u32);
                if live == 0 {
                    assert_ne!(__cpuid_count(abi::REMAINING_COUNT + 1, 0).eax, 0);
                    peer_container = None;
                    if crate::mappings::channel::PAIR_COPY {
                        stop_primary = true;
                    } else if after_listen {
                        assert_ne!(__cpuid_count(abi::REMAINING_COUNT + 4, 0).eax, 0);
                        health_pid = Some(launch_health());
                    }
                }
            }
        }
        if stop_primary {
            stop_primary = __cpuid_count(abi::STOP_CONTAINER + container, 0).eax != 0;
        }
        if let Some((owner, process)) = fourth_container {
            let finished = if crate::mappings::channel::PAIR_COPY { second_container.is_none() }
                else { __cpuid_count(abi::REMAINING_COUNT + process, 0).eax == 0 };
            if finished && __cpuid_count(abi::STOP_CONTAINER + owner, 0).eax == 0 {
                fourth_container = None;
            }
        }
        if writer_held && __cpuid_count(abi::REMAINING_COUNT + 4, 0).eax == 0
            && __cpuid_count(abi::EXIT_STATUS + 4, 0).eax == 0 {
            assert_eq!(__cpuid_count(abi::RESUME + 3, 0).eax, 0);
            writer_held = false;
        }
        if reader_held && !writer_held && __cpuid_count(abi::REMAINING_COUNT + 3, 0).eax == 0 {
            assert_eq!(__cpuid_count(abi::RESUME, 0).eax, 0);
            reader_held = false;
        }
        // Keep each VM's aggregate time quantum when its provisioned vCPUs retire.
        // Signals can coalesce, so read the current count under each grant.
        for (slot, &quantum) in scheduling_policy::QUANTA.iter().enumerate() {
            let left = __cpuid_count(abi::REMAINING_COUNT + slot as u32, 0).eax;
            if left > 0 && left < counts[slot] {
                let ticks = u64::from(quantum) * u64::from(counts[slot]) / u64::from(left);
                let ticks = ticks.min(u64::from(u32::MAX)) as u32;
                assert_eq!(__cpuid_count(abi::SET_QUANTUM + slot as u32, ticks).eax, 0);
            }
        }
    }
}
