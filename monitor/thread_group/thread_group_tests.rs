// SPDX-License-Identifier: GPL-2.0-only
use super::*;

#[test]
fn usr1_requires_a_live_thread_in_the_callers_group_and_a_valid_disposition() {
    if crate::guest_memory_layout::CORE_THREADS < 2 { return; }
    static RAM: GuestRam = GuestRam::new();
    let mut group = ThreadGroup::with_endpoint(crate::guest_memory_layout::core_thread_endpoint_index(0), 2);
    assert!(RAM.write(RAM.process_ids_address(0), &5u64.to_le_bytes()));
    group.contexts[1].id = ThreadId(99);
    let mut regs = GuestRegisters::new();
    regs.gpr[0] = 234;
    regs.gpr[5] = 6;
    regs.gpr[4] = 99;
    regs.gpr[3] = SIGUSR1;
    assert_eq!(group.call(&RAM, &mut regs), Some((-3i64) as u64));
    regs.gpr[5] = 5;
    regs.gpr[4] = 100;
    assert_eq!(group.call(&RAM, &mut regs), Some((-3i64) as u64));
    regs.gpr[4] = 99;
    assert_eq!(group.call(&RAM, &mut regs), Some((-95i64) as u64));
    assert!(RAM.write(crate::guest_memory::SIGNAL_ACTIONS + 9*32, &1u64.to_le_bytes()));
    assert_eq!(group.call(&RAM, &mut regs), Some(0));
    assert!(group.contexts[1].pending_signal.is_none());
    regs.gpr[0] = 15;
    assert_eq!(group.call(&RAM, &mut regs), Some(EINVAL));
}

#[test]
fn blocking_wait_resumes_only_when_a_matching_child_is_reapable() {
    static RAM: GuestRam = GuestRam::new();
    let mut threads = ThreadGroup::new();
    let mut regs = GuestRegisters::new();
    let mut generation = 1;
    threads.children.start(0, ProcessId(2)).unwrap();
    regs.gpr[0] = 61;
    regs.gpr[5] = 2;
    assert_eq!(threads.call(&RAM, &mut regs), Some(0));
    assert_eq!(threads.prepare_for_entry(0, &mut generation, &RAM, &mut regs,
        || panic!("blocked child wait selected a VMCS")), Some(false));
    threads.child_exited(7);
    let selections = core::cell::Cell::new(0);
    assert_eq!(threads.prepare_for_entry(0, &mut generation, &RAM, &mut regs, || {
        selections.set(selections.get() + 1);
        Some(())
    }), Some(true));
    assert_eq!(selections.get(), 1);
    assert_eq!(regs.gpr[0], 2);
    regs.gpr[0] = 61;
    assert_eq!(threads.call(&RAM, &mut regs), Some((-10i64) as u64));
}

#[test]
fn fork_vm_vfork_waits_for_inheritance_then_exec_or_exit() {
    use core::sync::atomic::Ordering::Release;
    static RPC_ENDPOINTS: crate::guest_memory::RpcEndpointTable = crate::guest_memory::RpcEndpointTable::new();
    static RAM: GuestRam = GuestRam::with_rpc_endpoints(&[], &RPC_ENDPOINTS);
    let rpc_endpoint = RPC_ENDPOINTS.socket_endpoint(0).unwrap();
    let mut regs = GuestRegisters::new();
    let mut generation = 1;
    let pid = 42;
    for released in [pid | crate::guest_memory_layout::EXEC_GENERATION, 0, pid + 1] {
        let mut parent = ThreadGroup::with_rpc_endpoints(0, 2, &RPC_ENDPOINTS);
        parent.contexts[1].id = ThreadId(2);
        let mut helper = 2;
        parent.pending_inheritance = Some(PendingFork { endpoint: 0, pid, wait_for_exec: false });
        parent.wait_for_fork_vm_exec().unwrap();
        rpc_endpoint.peer.inherited_pid.store(0, Release);
        rpc_endpoint.socket_control().fork_generation.store(pid, Release);
        assert_eq!(parent.prepare(0, &mut generation, &RAM, &mut regs), Some(false));
        rpc_endpoint.peer.inherited_pid.store(pid, Release);
        assert_eq!(parent.prepare(0, &mut generation, &RAM, &mut regs), Some(false));
        // A sibling cannot race the child's exec or reuse its descriptors.
        assert_eq!(parent.prepare(1, &mut helper, &RAM, &mut regs), Some(false));
        rpc_endpoint.socket_control().fork_generation.store(released, Release);
        assert_eq!(parent.prepare(1, &mut helper, &RAM, &mut regs), Some(true));
        assert_eq!(parent.prepare(0, &mut generation, &RAM, &mut regs), Some(true));
    }
}

#[test]
fn vfork_child_shares_bytes_but_exit_restores_parent_state() {
    static RAM: GuestRam = GuestRam::new();
    let mut fork_vm = ThreadGroup::with_endpoint(3, 1);
    let mut regs = GuestRegisters::new();
    regs.gpr[4] = 123;
    RAM.write(RAM.process_ids_address(0), &2u64.to_le_bytes());
    assert_eq!(fork_vm.vfork(&RAM, &mut regs, 0), Some(0));
    let process_ids = read64(&RAM, RAM.process_ids_address(0));
    assert_eq!(process_ids >> 32, 2);
    assert_eq!(fork_vm.vfork(&RAM, &mut regs, 0), Some(EAGAIN));
    regs.gpr[0] = 112;
    assert_eq!(fork_vm.call(&RAM, &mut regs), Some(process_ids as u32 as u64));
    assert_eq!(fork_vm.call(&RAM, &mut regs), Some((-1i64) as u64));
    regs.gpr[4] = 0;
    RAM.write(crate::guest_memory::SIGNAL_ACTIONS, &[9]);
    RAM.write(RAM.clear_tid_address(0), &12u64.to_le_bytes());
    let shared = crate::guest_memory::STACK_TOP - 8;
    RAM.write(shared, &7u64.to_le_bytes());
    assert_eq!(fork_vm.exit_vfork(&RAM, &mut regs, 7), Some(true));
    assert_eq!(regs.gpr[4], 123);
    assert_eq!(regs.gpr[0], process_ids as u32 as u64);
    assert_eq!(read64(&RAM, RAM.process_ids_address(0)), 2);
    assert_eq!(read64(&RAM, RAM.clear_tid_address(0)), 0);
    assert_eq!(read64(&RAM, crate::guest_memory::SIGNAL_ACTIONS), 0);
    assert_eq!(read64(&RAM, crate::guest_memory::SESSION_LEADER), 0);
    assert_eq!(read64(&RAM, shared), 7);
    assert_eq!(fork_vm.children.try_wait(process_ids as i32, |status| status == 7 << 8), process_ids as i32 as i64);
}

#[test]
fn application_vfork_requires_its_other_threads_to_be_waiting() {
    static RAM: GuestRam = GuestRam::new();
    let mut group = ThreadGroup::with_endpoint(0, 2);
    let mut regs = GuestRegisters::new();
    group.contexts[1].id = ThreadId(2);
    assert_eq!(group.vfork(&RAM, &mut regs, 0), Some(EAGAIN));
    group.contexts[1].wait_child = Some((3, 0, false));
    assert_eq!(group.vfork(&RAM, &mut regs, 0), Some(0));
    assert_eq!(group.exit_vfork(&RAM, &mut regs, 0), Some(true));
    assert_eq!(group.contexts[1].wait_child, Some((3, 0, false)));
}

#[test]
fn exec_releases_vfork_parent_before_the_child_exits() {
    static RAM: GuestRam = GuestRam::new();
    let mut fork_vm = ThreadGroup::with_endpoint(1, 1);
    let mut regs = GuestRegisters::new();
    assert_eq!(fork_vm.vfork(&RAM, &mut regs, 0), Some(0));
    fork_vm.begin_exec(&RAM, &mut regs).unwrap();
    let pid = regs.gpr[0] as i32;
    assert!(!fork_vm.vfork_active());
    assert_eq!(fork_vm.children.try_wait(pid, |_| unreachable!()), 0);
    fork_vm.finish_exec(7).unwrap();
    assert_eq!(fork_vm.children.try_wait(pid, |status| status == 7 << 8), i64::from(pid));
}

#[test]
fn exited_children_keep_their_status_without_occupying_the_execution_entry() {
    static RAM: GuestRam = GuestRam::new();
    let mut fork_vm = ThreadGroup::with_endpoint(1, 1);
    let mut regs = GuestRegisters::new();
    let mut pids = [0; 2];
    for (i, pid) in pids.iter_mut().enumerate() {
        assert_eq!(fork_vm.vfork(&RAM, &mut regs, 0), Some(0));
        assert_eq!(fork_vm.exit_vfork(&RAM, &mut regs, i as u8), Some(true));
        *pid = regs.gpr[0] as i32;
    }
    assert_ne!(pids[0], pids[1]);
    for (i, &pid) in pids.iter().enumerate().rev() {
        assert_eq!(fork_vm.children.try_wait(pid, |s| s == (i as i32) << 8), i64::from(pid));
    }
}

#[test]
fn faulted_process_waits_for_service_ack_before_reuse() {
    use crate::guest_memory_layout::{RpcDirection, RpcEndpoint, ReceiveResult};
    static RAM: GuestRam = GuestRam::new();
    let endpoints = RAM.rpc_endpoints();
    let mut group = ThreadGroup::with_rpc_endpoints(0, 2, endpoints);
    group.contexts[1].id = ThreadId(7);
    group.contexts[1].syscall = group.contexts[0].syscall.for_fork(1);
    let mut regs = [0; 15];
    regs[0] = 3; // close
    assert_eq!(group.contexts[1].syscall.call(&RAM, &mut regs), Some(true));
    let endpoint = endpoints.socket_endpoint(1).unwrap();
    let service = RpcEndpoint { outbound: RpcDirection::SocketReturn, own: endpoint.peer, peer: endpoint.own };
    assert!(matches!(service.receive(&mut [0; 64]), ReceiveResult::Message(_)));
    for _ in 0..2 {
        assert!(!group.try_retire_signalled_group(endpoints));
        assert!(group.live_threads().eq([0, 1]));
    }
    assert!(service.send(&(-4i64).to_le_bytes()));
    assert!(group.try_retire_signalled_group(endpoints));
    assert!(group.live_threads().eq([]));
    assert_eq!(endpoint.try_receive(&mut []), ReceiveResult::Empty);
    for signal in [FatalSignal::Trap, FatalSignal::SegmentationFault, FatalSignal::Arithmetic,
                   FatalSignal::IllegalInstruction, FatalSignal::Interrupt, FatalSignal::Quit, FatalSignal::Terminated] {
        assert_eq!(FatalSignal::from_drain_code(signal as u64).unwrap() as u64, signal as u64);
    }
    assert!(FatalSignal::from_drain_code(0).is_none());
}

#[test]
fn signalled_multithreaded_process_releases_all_contexts() {
    static ENDPOINTS: crate::guest_memory::RpcEndpointTable = crate::guest_memory::RpcEndpointTable::new();
    let mut group = ThreadGroup::with_rpc_endpoints(0, 2, &ENDPOINTS);
    group.contexts[1].id = ThreadId(2);
    group.next_id = 3;
    assert!(group.live_threads().eq([0, 1]));
    assert!(group.try_retire_signalled_group(&ENDPOINTS));
    assert!(group.live_threads().eq([]));
    assert_eq!(group.relaunch(), Some(3));
    assert!(!group.select_live(1, ThreadId(2)));
}

#[test]
fn guest_clock_follows_thread_incarnation() {
    let mut group = ThreadGroup::with_endpoint(0, 2);
    group.contexts[1].id = ThreadId(2);
    assert_eq!(group.charge_guest(0, ThreadId(1), 7), Some(7));
    assert_eq!(group.charge_guest(1, ThreadId(2), 3), Some(3));
    assert_eq!(group.charge_guest(0, ThreadId(1), 5), Some(12));
    group.retire_group();
    group.next_id = 3;
    assert_eq!(group.relaunch(), Some(3));
    assert_eq!(group.charge_guest(0, ThreadId(1), 100), None);
    assert_eq!(group.charge_guest(0, ThreadId(3), 1), Some(1));
}

#[test]
fn stale_syscall_cannot_select_a_recycled_thread() {
    let mut group = ThreadGroup::with_endpoint(0, 2);
    group.contexts[1].id = ThreadId(7);
    assert!(group.select_live(0, ThreadId(1)));
    assert!(!group.select_live(1, ThreadId(2)));
    assert_eq!(group.active, 0);
    assert!(group.select_live(1, ThreadId(7)));
    group.retire_group();
    assert!(!group.select_live(1, ThreadId(7)));
}

#[test]
fn supervised_relaunch_uses_a_fresh_tid_and_preserves_cpu_admission() {
    let mut group = ThreadGroup::with_endpoint(0, 2);
    assert_eq!(group.relaunch(), None);
    let admitted = group.admitted;
    group.next_id = 9;
    group.retire_group();
    assert_eq!(group.relaunch(), Some(9));
    assert!(group.live_threads().eq([0]));
    assert_eq!(group.admitted, admitted);
    assert!(group.select_live(0, ThreadId(9)));
    assert!(!group.select_live(0, ThreadId(1)));
    assert_eq!(group.next_id, 10);
}

#[test]
fn leader_exec_retires_sibling_futex_wait_and_preserves_the_leader() {
    let mut group = ThreadGroup::new();
    group.contexts[1].id = ThreadId(7);
    group.contexts[1].wait = Some(ThreadWait::Futex { addr: 4096, bits: 1, deadline: None });
    group.active = 1;
    assert!(!group.retire_exec_siblings());
    assert!(group.live_threads().eq([0, 1]));
    group.active = 0;
    assert!(group.retire_exec_siblings());
    assert!(group.live_threads().eq([0]));
    assert!(group.contexts[1].wait.is_none());
}

#[test]
fn signal_action_preserves_overlapping_input_and_rejects_bad_output() {
    use crate::guest_memory::{ExtendedPageTable, LinuxPages, STACK_TOP};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_test_bank(&HIGH, crate::guest_memory::workload::FILES, &crate::guest_memory::PEER_ENDPOINTS);
    ExtendedPageTable::new().init(&RAM, crate::guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let mut group = ThreadGroup::with_rpc_endpoints(0, 1, &crate::guest_memory::PEER_ENDPOINTS);
    let mut call = |input, output| {
        let mut regs = GuestRegisters::new();
        regs.gpr[0] = crate::guest_kernel_local_syscalls::RT_SIGACTION;
        regs.gpr[5] = 10;
        regs.gpr[4] = input;
        regs.gpr[3] = output;
        regs.gpr[9] = 8;
        group.call(&RAM, &mut regs)
    };
    let addr = STACK_TOP - 1024;
    let ptr = addr as u64;
    let mut result = [0; 32];
    assert!(RAM.write(addr, &[42; 32]));
    assert_eq!(call(ptr, ptr), Some(0));
    assert!(RAM.read(addr, &mut result));
    assert_eq!(result, [0; 32]);
    assert_eq!(call(ptr, u64::MAX), Some(EFAULT));
    assert_eq!(call(0, ptr), Some(0));
    assert!(RAM.read(addr, &mut result));
    assert_eq!(result, [42; 32]);
}

#[test]
fn peer_wait_consumes_only_its_targeted_shutdown_signal() {
    use crate::guest_memory::{ExtendedPageTable, LinuxPages, PEER_ENDPOINTS, STACK_TOP};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_test_bank(&HIGH, crate::guest_memory::workload::FILES, &PEER_ENDPOINTS);
    ExtendedPageTable::new().init(&RAM, crate::guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let set = STACK_TOP - 512;
    let info = set + 16;
    assert!(RAM.write(set, &TERM_MASK.to_le_bytes()));
    assert!(RAM.write(RAM.process_ids_address(0), &1u64.to_le_bytes()));
    assert!(RAM.write(RAM.signal_mask_address(0), &TERM_MASK.to_le_bytes()));
    for send_first in [false, true] {
        let mut group = ThreadGroup::with_rpc_endpoints(0, 1, &PEER_ENDPOINTS);
        let mut regs = GuestRegisters::new();
        let mut generation = 1;
        let send = |group: &mut ThreadGroup, tid| {
            let mut r = GuestRegisters::new();
            r.gpr[0] = 234;
            r.gpr[5] = 1;
            r.gpr[4] = tid;
            r.gpr[3] = SIGTERM;
            group.call(&RAM, &mut r)
        };
        assert_eq!(send(&mut group, 2), Some((-3i64) as u64));
        if send_first { assert_eq!(send(&mut group, 1), Some(0)); }
        regs.gpr[0] = 128;
        regs.gpr[5] = set as u64;
        regs.gpr[4] = info as u64;
        regs.gpr[9] = 8;
        assert_eq!(group.call(&RAM, &mut regs), Some(0));
        if !send_first {
            assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(false));
            assert_eq!(send(&mut group, 1), Some(0));
        }
        assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(true));
        assert_eq!(regs.gpr[0], SIGTERM);
        let mut bytes = [0; SIGINFO_BYTES];
        assert!(RAM.read(info, &mut bytes));
        assert_eq!(&bytes[0..4], &(SIGTERM as u32).to_le_bytes());
        assert_eq!(&bytes[8..12], &(-6i32).to_le_bytes());
        assert_eq!(&bytes[16..20], &1u32.to_le_bytes());
        assert_eq!(&bytes[20..24], &crate::guest_kernel_local_syscalls::USER_ID.to_le_bytes());
    }
}

#[test]
fn sleeping_helper_becomes_eligible_on_wake_timeout_or_signal() {
    let mut group = ThreadGroup::with_endpoint(0, 2);
    group.active = 1;
    group.contexts[1].id = ThreadId(2);
    group.wait_on_futex(4096, 1, None);
    assert!(group.helper_blocked(1));
    assert_eq!(group.wake(4096, 1, 2), 0);
    assert!(group.helper_blocked(1));
    assert_eq!(group.wake(4096, 1, 1), 1);
    assert!(!group.helper_blocked(1));
    // Test clock is fixed at 1,000 ms.
    group.wait_on_futex(4096, 1, Some((1, 1001)));
    assert!(group.helper_blocked(1));
    group.wait_on_futex(4096, 1, Some((1, 1000)));
    assert!(!group.helper_blocked(1));
    assert!(group.contexts[1].wait.is_some());
    assert!(group.pending_futex_timeout(1));
    group.wake(4096, 1, 1);
    assert!(!group.pending_futex_timeout(1));
    group.contexts[1].wait = None;
    group.contexts[1].term_wait = Some(0);
    assert!(group.helper_blocked(1));
    group.contexts[1].pending_term = Some(SignalInfo::Thread(1));
    assert!(!group.helper_blocked(1));
}

#[test]
fn futex_wakes_follow_arrival_order_even_when_a_low_entry_requeues() {
    let mut group = ThreadGroup::new();
    for (thread_index, bits) in [(0, 1), (2, 2), (3, 1), (1, 1)] {
        group.active = thread_index;
        group.wait_on_futex(4096, bits, None);
    }
    assert_eq!(group.wake(4096, 1, 1), 1);
    assert!(!group.futex_waiting(0));
    group.active = 0;
    group.wait_on_futex(4096, 1, None);
    assert_eq!(group.wake(4096, 1, 1), 1);
    assert!(group.last_futex_wake().eq([3]));
    assert!(!group.futex_waiting(3));
    assert!(group.futex_waiting(0) && group.futex_waiting(1) && group.futex_waiting(2));
    assert_eq!(group.wake(4096, 2, u32::MAX), 2);
    assert!(group.futex_waiting(0));
    assert!(!group.futex_waiting(1) && !group.futex_waiting(2));
    assert!(group.last_futex_wake().eq([1, 2]));
    assert_eq!(group.wake(4100, 1, 1), 0);
    assert!(group.last_futex_wake().eq([]));
}

#[test]
fn child_notifications_coalesce_while_masked_without_consuming_wait_status() {
    static RAM: GuestRam = GuestRam::new();
    let mut group = ThreadGroup::new();
    let mut regs = GuestRegisters::new();
    let mut generation = 1;
    let mask = RAM.signal_mask_address(0);
    assert!(RAM.write(mask, &(1u64 << (SIGCHLD - 1)).to_ne_bytes()));
    for index in 0..2 {
        let wait_index = ForkTarget::ForkVm(index).wait_index();
        group.children.start(wait_index, ProcessId(20 + index as i32)).unwrap();
        group.fork_vm_terminated(index, ProcessTermination::Exit(0)).unwrap();
    }
    assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(true));
    assert!(group.child_notice.is_some());
    assert!(RAM.write(mask, &0u64.to_ne_bytes()));
    // Unmasking cannot redirect a pending exception into the signal handler.
    vmx::ENTRY_PENDING.set(true);
    assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(true));
    assert!(group.child_notice.is_some());
    vmx::ENTRY_PENDING.set(false);
    // The default disposition ignores the notification, preserving both exits.
    assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(true));
    assert!(group.child_notice.is_none());
    assert!(group.contexts[0].pending_signal.is_none());
    for pid in [20, 21] {
        assert_eq!(group.children.try_wait(pid, |_| true), i64::from(pid));
    }
}

#[test]
fn every_fork_vm_has_a_wait_entry_even_with_a_small_thread_budget() {
    let mut children = child_processes::ChildTable::<CHILD_CAPACITY>::new();
    children.start(0, ProcessId(1)).unwrap();
    for fork_vm in 0..crate::guest_memory_layout::FORK_VM_COUNT {
        children.start(ForkTarget::ForkVm(fork_vm).wait_index(), ProcessId(2 + fork_vm as i32)).unwrap();
    }
}

#[test]
fn fork_vm_banks_lease_the_same_local_entries_independently() {
    use crate::{guest_memory_layout, guest_memory};
    let mut held = Vec::new();
    for (i, layout) in guest_memory_layout::PROCESS_LAYOUTS.iter().enumerate() {
        let ram = GuestRam::with_rpc_endpoints(&[], guest_memory::PROCESS_ENDPOINT_TABLES[i]);
        if layout.fork_vms == 0 {
            assert!(helper_pool(&ram, 0).is_none());
            continue;
        }
        let pool = helper_pool(&ram, 0).unwrap();
        for fork_vm in layout.first_fork_vm..layout.first_fork_vm + layout.fork_vms {
            assert_eq!(guest_memory_layout::fork_vm_bank(fork_vm), Some(i));
            let local = guest_memory_layout::local_fork_vm(fork_vm);
            assert_eq!(local, fork_vm - layout.first_fork_vm);
            let endpoint_index = guest_memory_layout::fork_vm_endpoint_index(local);
            assert!(core::ptr::eq(pool, helper_pool(&ram, endpoint_index).unwrap()));
            let handle = layout.endpoint_index + endpoint_index;
            assert_eq!(ram.rpc_endpoints().local_reply_index(handle), Some(endpoint_index));
            assert_eq!(guest_memory::PEER_ENDPOINTS.local_reply_index(handle), None);
            assert_eq!(guest_memory::APPLICATION_ENDPOINTS.local_reply_index(handle), None);
        }
        for index in 1..layout.threads {
            let lease = pool.acquire().unwrap();
            assert_eq!(lease.index(), index);
            held.push(lease);
        }
        assert!(pool.acquire().is_none());
    }
    if guest_memory_layout::APPLICATION_CHILDREN != 0 {
        let ram = GuestRam::with_rpc_endpoints(&[], &guest_memory::APPLICATION_ENDPOINTS);
        assert!(helper_pool(&ram, 0).is_none());
        let pool = helper_pool(&ram, guest_memory_layout::fork_vm_endpoint_index(0)).unwrap();
        for (local, fork_vm) in (0..guest_memory_layout::FORK_VM_COUNT).filter(|&w| guest_memory_layout::is_application_fork_vm(w)).enumerate() {
            assert_eq!(guest_memory_layout::local_fork_vm(fork_vm), local);
            let endpoint_index = guest_memory_layout::fork_vm_endpoint_index(local);
            assert_eq!(guest_memory::APPLICATION_ENDPOINTS.local_reply_index(endpoint_index), Some(endpoint_index));
            assert_eq!(guest_memory::PEER_ENDPOINTS.local_reply_index(endpoint_index), None);
            assert!(endpoint_index >= guest_memory_layout::APPLICATION_HELPER_BASE + guest_memory_layout::APPLICATION_HELPERS);
        }
        for i in 0..guest_memory_layout::APPLICATION_HELPERS {
            let lease = pool.acquire().unwrap();
            assert_eq!(lease.index(), guest_memory_layout::APPLICATION_THREADS + 1 + i);
            held.push(lease);
        }
        assert!(pool.acquire().is_none());
    }
    if guest_memory_layout::PEER_CHILDREN > 0 && guest_memory_layout::THREAD_POOL_LIMIT != 0 {
        let ram = GuestRam::with_rpc_endpoints(&[], &guest_memory::PEER_ENDPOINTS);
        let pool = helper_pool(&ram, 0).unwrap();
        assert_eq!(pool.acquire().unwrap().index(), 1);
    }
}

#[test]
fn task_variants_preserve_arguments_and_copy_child_info_before_reaping() {
    use crate::guest_memory::{ExtendedPageTable, LinuxPages, STACK_TOP};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    ExtendedPageTable::new().init(&RAM, crate::guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let dst = STACK_TOP - 512;
    let mut group = ThreadGroup::new();
    let mut regs = GuestRegisters::new();
    regs.gpr[0] = 247;
    regs.gpr[3] = dst as u64;
    regs.gpr[9] = 5;
    group.children.start(0, ProcessId(42)).unwrap();
    assert!(RAM.write(dst, &[0xaa; 128]));
    assert_eq!(group.call(&RAM, &mut regs), Some(0));
    assert_eq!(read64(&RAM, dst + 16), 0);
    group.children.exited(0, 13).unwrap();
    regs.gpr[3] = u64::MAX;
    assert_eq!(group.call(&RAM, &mut regs), Some(EFAULT));
    regs.gpr[3] = dst as u64;
    assert_eq!(group.call(&RAM, &mut regs), Some(0));
    // si_pid and si_uid are adjacent 32-bit fields in siginfo_t.
    let sender = read64(&RAM, dst + 16);
    assert_eq!(sender as u32, 42);
    assert_eq!(sender >> 32, u64::from(crate::guest_kernel_local_syscalls::USER_ID));
    assert_eq!(read64(&RAM, dst + 24), 13);
    assert_eq!(group.call(&RAM, &mut regs), Some((-10i64) as u64));
    let base = STACK_TOP as u64 - 8192;
    let args = [0x003d0f00, 0, base, base+4, 0, base, 4096, base+8];
    for (i, arg) in args.iter().enumerate() { assert!(RAM.write(dst + i*8, &arg.to_le_bytes())); }
    regs.gpr[0] = 435;
    regs.gpr[5] = dst as u64;
    regs.gpr[4] = 64;
    let before = regs.gpr;
    assert_eq!(crate::forwarded_linux_syscalls::task_call(&RAM, &regs.gpr),
        Ok((56, [args[0], base+4096, base+4, base, base+8, 0])));
    assert!(RAM.write(dst, &0u64.to_le_bytes()));
    assert_eq!(group.call(&RAM, &mut regs), Some((-38i64) as u64));
    assert_eq!(regs.gpr, before);

    use crate::guest_memory::PAGE;
    let stack = RAM.map_anonymous(PAGE * 2, 3).unwrap();
    RAM.change_anonymous(stack, PAGE, Some(0)).unwrap();
    assert!(!RAM.user_range(stack, PAGE * 2, true));
    assert!(RAM.write(dst, &args[0].to_le_bytes()));
    assert!(RAM.write(dst + 40, &(stack as u64).to_le_bytes()));
    // A stack ending inside the guard must still fail.
    assert_eq!(group.call(&RAM, &mut regs), Some(EINVAL));
    assert!(RAM.write(dst + 48, &(2 * PAGE as u64).to_le_bytes()));
    assert_eq!(group.call(&RAM, &mut regs), Some(2));
    assert_eq!(regs.gpr, before);
    assert!(!RAM.user_range(stack, PAGE, true));
}

#[test]
fn signal_target_is_local_to_live_children_and_survives_entry_reuse() {
    let mut parent = ThreadGroup::new();
    let wait_index = ForkTarget::ForkVm(0).wait_index();
    parent.children.start(wait_index, ProcessId(42)).unwrap();
    assert_eq!(ThreadGroup::new().signal_target(42, false), Err(-3));
    if crate::guest_memory_layout::FORK_VM_COUNT > 0 {
        assert_eq!(parent.signal_target(42, false), Ok(Some(0)));
    }
    parent.fork_vm_terminated(0, ProcessTermination::Exit(1)).unwrap();
    parent.children.start(wait_index, ProcessId(43)).unwrap();
    assert_eq!(parent.signal_target(42, true), Ok(None));
    assert_eq!(parent.signal_target(42, false), Err(-3));
    assert_eq!(parent.children.try_wait(42, |_| true), 42);
    assert_eq!(parent.signal_target(42, true), Err(-3));
}

#[test]
fn fork_vm_reuse_does_not_inherit_a_retired_helpers_pending_call() {
    static RPC_ENDPOINTS: crate::guest_memory::RpcEndpointTable = crate::guest_memory::RpcEndpointTable::new();
    static POOL: helper_thread_pool::ThreadPool = helper_thread_pool::ThreadPool::range(1, 1);
    static RAM: GuestRam = GuestRam::with_rpc_endpoints(&[], &RPC_ENDPOINTS);
    check_busy_helper(&RAM, &POOL, true);
}

#[test]
fn leader_exec_defers_a_busy_helper_endpoint_index_until_reply() {
    static RPC_ENDPOINTS: crate::guest_memory::RpcEndpointTable = crate::guest_memory::RpcEndpointTable::new();
    static POOL: helper_thread_pool::ThreadPool = helper_thread_pool::ThreadPool::range(1, 1);
    static RAM: GuestRam = GuestRam::with_rpc_endpoints(&[], &RPC_ENDPOINTS);
    check_busy_helper(&RAM, &POOL, false);
}

#[cfg(test)]
fn check_busy_helper(ram: &'static GuestRam,
                     pool: &'static helper_thread_pool::ThreadPool, reuse_fork_vm: bool) {
    use crate::guest_memory_layout::{RpcDirection, RpcEndpoint, ReceiveResult};
    let endpoints = ram.rpc_endpoints();
    let mut group = ThreadGroup::with_rpc_endpoints(0, 2, endpoints);
    group.contexts[1].id = ThreadId(7);
    group.contexts[1].syscall = group.contexts[0].syscall.for_fork(1);
    let mut regs = [0; 15];
    regs[0] = 3; // close
    assert_eq!(group.contexts[1].syscall.call(ram, &mut regs), Some(true));
    let endpoint = endpoints.socket_endpoint(1).unwrap();
    let service = RpcEndpoint { outbound: RpcDirection::SocketReturn, own: endpoint.peer, peer: endpoint.own };
    assert!(matches!(service.receive(&mut [0; 64]), ReceiveResult::Message(_)));
    assert!(!group.retire_exec_siblings());
    group.leases[1] = pool.acquire();
    if reuse_fork_vm {
        group.retire_group();
        // fork_into installs a new leader while the old RPC is draining.
        group.contexts[0].id = ThreadId(8);
    }
    assert!(group.retire_exec_siblings());
    assert!(group.live_threads().eq([0]));
    let drain = |endpoint_index| endpoints.socket_endpoint(endpoint_index).unwrap().try_receive(&mut []) != ReceiveResult::Empty;
    pool.reclaim(drain);
    assert!(pool.acquire().is_none());
    assert!(service.send(&0u64.to_le_bytes()));
    pool.reclaim(drain);
    assert_eq!(pool.acquire().unwrap().index(), 1);
    assert_eq!(endpoint.try_receive(&mut []), ReceiveResult::Empty);
}

#[test]
fn sibling_target_requires_two_live_children_of_one_parent() {
    if crate::guest_memory_layout::FORK_VM_COUNT < 2 { return; }
    let mut parent = ThreadGroup::new();
    let a = ForkTarget::ForkVm(0).wait_index();
    let b = ForkTarget::ForkVm(1).wait_index();
    parent.children.start(a, ProcessId(42)).unwrap();
    assert_eq!(parent.sibling_target(0, 42, 43), Err(-3));
    parent.children.start(b, ProcessId(43)).unwrap();
    assert_eq!(parent.sibling_target(0, 42 | crate::guest_memory_layout::EXEC_GENERATION, 43), Ok(1));
    assert_eq!(parent.sibling_target(0, 42, 42), Err(-3));
    assert_eq!(parent.sibling_target(1, 42, 43), Err(-3));
    parent.fork_vm_terminated(1, ProcessTermination::Exit(0)).unwrap();
    parent.children.start(b, ProcessId(44)).unwrap();
    assert_eq!(parent.sibling_target(0, 42, 43), Err(-3));
    assert_eq!(parent.sibling_target(1, 43, 42), Err(-3));
    assert_eq!(parent.sibling_target(1, 44, 42), Ok(0));
}

#[test]
fn fork_vm_term_respects_masks_dispositions_and_wait_status() {
    static HIGH: crate::guest_memory::LinuxPages = crate::guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let role = crate::guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION);
    crate::guest_memory::ExtendedPageTable::new().init(&RAM, role, crate::TEST_PROGRAM).unwrap();
    let mut group = ThreadGroup::new();
    let base = crate::guest_memory::SIGNAL_ACTIONS + (SIGTERM as usize - 1) * 32;
    let mask = RAM.signal_mask_address(0);
    assert!(RAM.write(mask, &TERM_MASK.to_le_bytes()));
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Deferred);
    assert!(RAM.write(base, &1u64.to_le_bytes()));
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Consumed);
    assert!(group.contexts[0].pending_signal.is_none());
    assert!(RAM.write(mask, &[0; 8]));
    assert!(RAM.write(base, &[0; 8]));
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Terminate);
    group.children.start(0, ProcessId(42)).unwrap();
    group.children.terminated(0, ProcessTermination::Signal(FatalSignal::Terminated)).unwrap();
    assert_eq!(group.children.try_wait(42, |status| status == 15), 42);

    let entry = RAM.start(role).0;
    assert!(RAM.write(base, &entry.to_le_bytes()));
    assert!(RAM.write(base + 8, &0x04000000u64.to_le_bytes()));
    assert!(RAM.write(base + 16, &entry.to_le_bytes()));
    group.contexts[0].wait_child = Some((123, 0, false));
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Consumed);
    assert_eq!(group.contexts[0].pending_signal.as_ref().unwrap().number, SIGTERM);
    assert!(group.contexts[0].wait_child.is_none());
    assert_eq!(group.contexts[0].wait.unwrap().expired(millis), Some(Some(-4)));
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Deferred);
}


#[test]
fn fork_vm_interrupt_checks_inherited_session_and_uses_its_own_mask() {
    static RAM: GuestRam = GuestRam::new();
    for raw in [0, u64::MAX, u32::MAX as u64, i32::MIN as u64] {
        assert_eq!(fork_vm_target(raw), Err(-22));
    }
    assert_eq!(fork_vm_target(42), Ok((42, false)));
    for raw in [(-42i32) as u64, (-42i32) as u32 as u64] {
        assert_eq!(fork_vm_target(raw), Ok((42, true)));
    }
    static MEMBER: GuestRam = GuestRam::new();
    assert!(!in_process_group(&RAM, 42));
    assert!(!in_process_group(&RAM, 0));
    assert!(RAM.write(crate::guest_memory::SESSION_LEADER, &42u64.to_ne_bytes()));
    assert!(in_process_group(&RAM, 42));
    RAM.inherit_signal_page(&MEMBER).unwrap();
    assert!(in_process_group(&MEMBER, 42));
    assert!(MEMBER.write(crate::guest_memory::SESSION_LEADER, &43u64.to_ne_bytes()));
    assert!(!in_process_group(&MEMBER, 42));
    assert!(in_process_group(&RAM, 42));
    let mut group = ThreadGroup::new();
    let mask = RAM.signal_mask_address(0);
    for signal in [FatalSignal::Interrupt, FatalSignal::Quit] {
        let bit = 1u64 << (signal as u64 - 1);
        assert!(RAM.write(mask, &bit.to_ne_bytes()));
        assert_eq!(group.request_signal(&RAM, signal, 77), TermAction::Deferred);
        assert!(RAM.write(mask, &TERM_MASK.to_ne_bytes()));
        assert_eq!(group.request_signal(&RAM, signal, 77), TermAction::Terminate);
        assert!(RAM.write(crate::guest_memory::SIGNAL_ACTIONS + (signal as usize - 1) * 32, &1u64.to_ne_bytes()));
        assert_eq!(group.request_signal(&RAM, signal, 77), TermAction::Consumed);
        group.children.start(0, ProcessId(42)).unwrap();
        group.children.terminated(0, ProcessTermination::Signal(signal)).unwrap();
        assert_eq!(group.children.try_wait(42, |status| status == signal as i32), 42);
    }
}

#[test]
fn futex_signal_interrupt_supersedes_the_published_deadline() {
    let mut group = ThreadGroup::new();
    let hint = crate::cpu_run_queue::WaitHint::new();
    for deadline in [None, Some((1, 5000))] {
        group.wait_on_futex(4096, 1, deadline);
        hint.publish(group.wait_deadline(0));
        assert!(!hint.due(1000));
        group.contexts[0].interrupt_for_signal();
        // The signal path must recheck the actual wait even when the
        // timer would skip this group. The interrupted wait reports EINTR.
        assert!(hint.parked() && !group.futex_waiting(0));
        assert_eq!(group.contexts[0].wait.unwrap().expired(millis), Some(Some(-4)));
        hint.clear();
    }
}

#[test]
fn fork_vm_usr1_interrupts_only_the_addressed_live_thread() {
    static HIGH: crate::guest_memory::LinuxPages = crate::guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let role = crate::guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION);
    crate::guest_memory::ExtendedPageTable::new().init(&RAM, role, crate::TEST_PROGRAM).unwrap();
    let mut group = ThreadGroup::with_endpoint(crate::guest_memory_layout::fork_vm_endpoint_index(0), 2);
    group.contexts[1].id = ThreadId(99);
    assert!(RAM.write(RAM.process_ids_address(0), &42u64.to_le_bytes()));
    let base = crate::guest_memory::SIGNAL_ACTIONS + crate::guest_kernel_local_syscalls::action_offset(SIGUSR1, true).unwrap();
    let entry = RAM.start(role).0.to_le_bytes();
    assert!(RAM.write(base, &entry));
    assert!(RAM.write(base + 8, &0x04000000u64.to_le_bytes()));
    assert!(RAM.write(base + 16, &entry));
    group.active = 1;
    group.wait_on_futex(4096, 1, None);
    group.active = 0;
    let mut regs = GuestRegisters::new();
    regs.gpr[0] = 234;
    regs.gpr[3] = SIGUSR1;
    regs.gpr[4] = 99;
    regs.gpr[5] = 43;
    assert_eq!(group.call(&RAM, &mut regs), Some((-3i64) as u64));
    assert!(group.futex_waiting(1));
    regs.gpr[5] = 42;
    assert_eq!(group.call(&RAM, &mut regs), Some(0));
    assert!(group.contexts[0].pending_signal.is_none());
    assert_eq!(group.contexts[1].pending_signal.as_ref().unwrap().number, SIGUSR1);
    assert!(!group.futex_waiting(1));
    assert_eq!(group.contexts[1].wait.unwrap().expired(millis), Some(Some(-4)));
}

#[test]
fn fork_vm_term_sigsuspend_uses_a_temporary_mask() {
    static HIGH: crate::guest_memory::LinuxPages = crate::guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let role = crate::guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION);
    crate::guest_memory::ExtendedPageTable::new().init(&RAM, role, crate::TEST_PROGRAM).unwrap();
    let mut group = ThreadGroup::new();
    let mut regs = GuestRegisters::new();
    regs.gpr[0] = 130;
    assert_eq!(group.call(&RAM, &mut regs), Some(EINVAL));
    regs.gpr[4] = 8;
    assert_eq!(group.call(&RAM, &mut regs), Some(EFAULT));
    let mask = RAM.signal_mask_address(0);
    assert!(RAM.write(mask, &TERM_MASK.to_ne_bytes()));
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Deferred);
    let ptr = crate::guest_memory::launch_packet_limits::INITIAL_SP;
    assert!(RAM.write(ptr, &[0; 8]));
    regs.gpr[5] = ptr as u64;
    assert_eq!(group.call(&RAM, &mut regs), Some(0));
    assert!(RAM.write(ptr, &TERM_MASK.to_ne_bytes()));
    let mut generation = group.contexts[0].id.0;
    assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(false));
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Terminate);
    assert_eq!(read64(&RAM, mask), TERM_MASK);

    let base = crate::guest_memory::SIGNAL_ACTIONS + (SIGTERM as usize - 1) * 32;
    let entry = RAM.start(role).0.to_le_bytes();
    assert!(RAM.write(base, &entry));
    assert!(RAM.write(base + 8, &0x04000000u64.to_le_bytes()));
    assert!(RAM.write(base + 16, &entry));
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Consumed);
    vmx::ENTRY_PENDING.set(true);
    assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(false));
    vmx::ENTRY_PENDING.set(false);
    vmx::USER_RSP.set(ptr as u64);
    assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(true));
    vmx::USER_RSP.set(0);
    assert_eq!(regs.gpr[5], SIGTERM);
    assert!(group.contexts[0].suspend_mask.is_none());
    regs.gpr[0] = 15;
    assert_eq!(group.call(&RAM, &mut regs), Some((-4i64) as u64));
    assert_eq!(read64(&RAM, mask), TERM_MASK);
}

#[test]
fn fork_vm_term_siginfo_preserves_red_zone_and_restores_argument_registers() {
    static HIGH: crate::guest_memory::LinuxPages = crate::guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let role = crate::guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION);
    crate::guest_memory::ExtendedPageTable::new().init(&RAM, role, crate::TEST_PROGRAM).unwrap();
    let base = crate::guest_memory::SIGNAL_ACTIONS + (SIGTERM as usize - 1) * 32;
    let entry = RAM.start(role).0.to_le_bytes();
    assert!(RAM.write(base, &entry));
    assert!(RAM.write(base + 8, &0x14000004u64.to_le_bytes()));
    assert!(RAM.write(base + 16, &entry));
    let sp = crate::guest_memory::launch_packet_limits::INITIAL_SP;
    assert!(RAM.write(sp - 128, &[0xab; 128]));
    let mut group = ThreadGroup::new();
    let mut generation = group.contexts[0].id.0;
    let mut regs = GuestRegisters::new();
    regs.gpr[4] = 123;
    regs.gpr[3] = 456;
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Consumed);
    vmx::USER_RSP.set(sp as u64);
    assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(true));
    vmx::USER_RSP.set(0);
    assert_eq!(regs.gpr[5], SIGTERM);
    let mut info = [0; SIGINFO_BYTES];
    assert!(RAM.read(regs.gpr[4] as usize, &mut info));
    assert_eq!(&info[..4], &(SIGTERM as u32).to_le_bytes());
    assert_eq!(&info[8..12], &[0; 4]); // SI_USER
    assert_eq!(&info[20..24], &crate::guest_kernel_local_syscalls::USER_ID.to_le_bytes());
    assert_eq!(&info[16..20], &77u32.to_ne_bytes());
    let mut red_zone = [0; 128];
    assert!(RAM.read(sp - 128, &mut red_zone));
    assert_eq!(red_zone, [0xab; 128]);
    regs.gpr[0] = 15;
    group.call(&RAM, &mut regs).unwrap();
    assert_eq!((regs.gpr[4], regs.gpr[3]), (123, 456));
}

#[test]
fn fork_vm_child_siginfo_wakes_sigsuspend_without_reaping() {
    static HIGH: crate::guest_memory::LinuxPages = crate::guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let role = crate::guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION);
    crate::guest_memory::ExtendedPageTable::new().init(&RAM, role, crate::TEST_PROGRAM).unwrap();
    let entry = RAM.start(role).0.to_le_bytes();
    let base = crate::guest_memory::SIGNAL_ACTIONS + (SIGCHLD as usize - 1) * 32;
    assert!(RAM.write(base, &entry));
    assert!(RAM.write(base + 8, &0x04000004u64.to_le_bytes()));
    assert!(RAM.write(base + 16, &entry));
    let mut group = ThreadGroup::new();
    let mut generation = group.contexts[0].id.0;
    for (termination, code, value, status) in [
        (ProcessTermination::Exit(7), 1i32, 7i32, 7 << 8),
        (ProcessTermination::Signal(FatalSignal::Terminated), 2, 15, 15),
    ] {
        group.children.start(ForkTarget::ForkVm(0).wait_index(), ProcessId(42)).unwrap();
        group.contexts[0].suspend_mask = Some(0);
        group.fork_vm_terminated(0, termination).unwrap();
        let mut regs = GuestRegisters::new();
        vmx::USER_RSP.set(crate::guest_memory::launch_packet_limits::INITIAL_SP as u64);
        assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(true));
        vmx::USER_RSP.set(0);
        assert_eq!(regs.gpr[5], SIGCHLD);
        let mut info = [0; SIGINFO_BYTES];
        assert!(RAM.read(regs.gpr[4] as usize, &mut info));
        assert_eq!(&info[8..12], &code.to_ne_bytes());
        assert_eq!(&info[16..20], &42u32.to_ne_bytes());
        assert_eq!(&info[24..28], &value.to_ne_bytes());
        regs.gpr[0] = 15;
        assert_eq!(group.call(&RAM, &mut regs), Some((-4i64) as u64));
        assert_eq!(group.children.try_wait(42, |s| s == status), 42);
    }
}

#[test]
fn fork_vm_onstack_selects_registered_stack_and_checks_frame_bounds() {
    static HIGH: crate::guest_memory::LinuxPages = crate::guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let role = crate::guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION);
    crate::guest_memory::ExtendedPageTable::new().init(&RAM, role, crate::TEST_PROGRAM).unwrap();
    let action = crate::guest_memory::SIGNAL_ACTIONS + (SIGTERM as usize - 1) * 32;
    let entry = RAM.start(role).0.to_le_bytes();
    assert!(RAM.write(action, &entry));
    assert!(RAM.write(action + 8, &0x0c000000u64.to_le_bytes()));
    assert!(RAM.write(action + 16, &entry));
    let sp = crate::guest_memory::launch_packet_limits::INITIAL_SP & !15;
    let end = sp - 512;
    let mut group = ThreadGroup::new();
    let stack = &mut group.contexts[0].signal_stack;
    assert_eq!(stack.frame(sp as u64, true, 8), Some((sp - 136) as u64));
    let descriptor = sp - 64;
    assert!(RAM.write(descriptor, &(end - 2048).to_le_bytes()));
    assert!(RAM.write(descriptor + 8, &0u64.to_le_bytes()));
    assert!(RAM.write(descriptor + 16, &2048u64.to_le_bytes()));
    assert_eq!(stack.configure(&RAM, descriptor, 0), 0);
    assert_eq!(stack.frame(sp as u64, false, 8), Some((sp - 136) as u64));
    assert_eq!(stack.frame((end - 16) as u64, true, 8), Some((end - 152) as u64));
    assert_eq!(stack.frame((end - 2040) as u64, true, 8), None);
    let mut generation = group.contexts[0].id.0;
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Consumed);
    vmx::USER_RSP.set(sp as u64);
    assert_eq!(group.prepare(0, &mut generation, &RAM, &mut GuestRegisters::new()), Some(true));
    vmx::USER_RSP.set(0);
    let mut restored = [0; 8];
    assert!(RAM.read(end - 8, &mut restored));
    assert_eq!(restored, entry);
}

#[test]
fn private_futex_hint_survives_a_colliding_wake() {
    static HIGH: crate::guest_memory::LinuxPages = crate::guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    crate::guest_memory::ExtendedPageTable::new().init(&RAM, crate::guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let mut group = ThreadGroup::new();
    let addr = crate::guest_memory::launch_packet_limits::STACK_COPY_START;
    let collision = addr + 256;
    assert_eq!(futex_queue::bucket(addr), futex_queue::bucket(collision));
    let hint = crate::guest_kernel_local_syscalls::FUTEX_HINTS + usize::from(futex_queue::bucket(addr));
    let published = || {
        let mut byte = [0];
        assert!(RAM.read(hint, &mut byte));
        byte[0]
    };
    assert!(RAM.write(addr, &0u32.to_ne_bytes()));
    let mut regs = GuestRegisters::new();
    regs.gpr[0] = 202;
    regs.gpr[5] = addr as u64;
    regs.gpr[4] = 128;
    assert_eq!(group.call(&RAM, &mut regs), Some(0));
    assert!(group.futex_waiting(0));
    assert_eq!(published(), 1);
    regs.gpr[4] = 129;
    regs.gpr[3] = 1;
    regs.gpr[5] = collision as u64;
    assert_eq!(group.call(&RAM, &mut regs), Some(0));
    assert_eq!(published(), 1);
    regs.gpr[5] = addr as u64;
    assert_eq!(group.call(&RAM, &mut regs), Some(1));
    assert_eq!(published(), 0);
}

#[test]
fn process_term_wait_accepts_a_masked_parent_signal_once() {
    use crate::guest_memory::{ExtendedPageTable, LinuxPages, STACK_TOP};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let role = crate::guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION);
    ExtendedPageTable::new().init(&RAM, role, crate::TEST_PROGRAM).unwrap();
    let mut group = ThreadGroup::new();
    let set = STACK_TOP - 512;
    let info = set + 16;
    assert!(RAM.write(set, &TERM_MASK.to_le_bytes()));
    assert!(RAM.write(RAM.signal_mask_address(0), &TERM_MASK.to_le_bytes()));
    let mut regs = GuestRegisters::new();
    regs.gpr[0] = 128;
    regs.gpr[5] = set as u64;
    regs.gpr[4] = info as u64;
    regs.gpr[9] = 8;
    assert_eq!(group.call(&RAM, &mut regs), Some(0));
    let mut generation = 1;
    assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(false));
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Consumed);
    assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(true));
    assert_eq!(regs.gpr[0], SIGTERM);
    let mut bytes = [0; SIGINFO_BYTES];
    assert!(RAM.read(info, &mut bytes));
    assert_eq!(bytes, sender_info(SIGTERM, SI_USER, 77));
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 78), TermAction::Deferred);
}

#[test]
fn container_stop_discards_thread_state_and_admission() {
    let mut group = ThreadGroup::with_endpoint(0, 2);
    group.next_id = 91;
    group.running_subprocess = Some(4);
    group.contexts[1].id = ThreadId(90);
    group.contexts[1].guest_ticks = 999;
    assert!(group.select_live(1, ThreadId(90)));
    group.discard_process();
    assert!(group.live_threads().eq([]));
    assert_eq!(group.active, 0);
    assert_eq!(group.next_id, 2);
    assert_eq!(group.running_subprocess, None);
    assert!(group.admitted.iter().all(|&enabled| !enabled));
    assert!(group.contexts.iter().all(|thread| thread.guest_ticks == 0));
    group.prepare_process(0, 1, &crate::guest_memory::PEER_ENDPOINTS, false);
    assert!(group.live_threads().eq([0]));
    assert_eq!(group.admitted.iter().filter(|&&active| active).count(), 1);
    assert!(core::ptr::eq(group.contexts[0].syscall.rpc_endpoints(), &crate::guest_memory::PEER_ENDPOINTS));
    group.discard_process();
    group.prepare_process(0, 1, &crate::guest_memory::APPLICATION_ENDPOINTS, true);
    assert!(group.live_threads().eq([]));
}
