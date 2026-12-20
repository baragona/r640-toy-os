// SPDX-License-Identifier: GPL-2.0-only
//! Dispatch syscall exits and publish the resulting process state.
use super::fork_exec::{fork_child, handle_vfork_exec};
use super::{
    AtomicU64, BELLS, DOMAIN_KINDS, DomainKind, DIAGNOSTIC, handoff,
    EXIT_PAGES, FORK_VMS, FORK_VM_QUEUE_BASE,
    ForkState, GuestRam, LAUNCH, LINUX_ID, ORIGINAL_VMS, Ordering, PROFILE, LaunchGrants,
    QUEUE_BASES, RAM, RESTART_REQUESTED, RUN_START, THREADS, VCPU_SCHEDULES,
    VM_SCHEDULES, VmId, affinity, check_tables, cpu_rendezvous, elapsed_ms,
    fork_vm_generation, fork_vm_report, forwarded_linux_syscalls, guest_memory,
    guest_memory_layout, handle_image_call, initialize_image, process_tree,
    publish_fork_vm_helpers, publish_fork_vm_termination, publish_thread_contexts, report_exit,
    reserved_process, same_container, serial_progress_log, signal_fork_vm, start_application_processors,
    stop_fork_vm_vcpus, thread_group, vm_index, vmcs_fields, vmx, wake_finished_futex,
};

fn handle_process_call(
    group: &mut thread_group::ThreadGroup,
    cpu: &mut vmx::VirtualCpu,
    id: usize,
    thread_index: usize,
    started: bool,
) -> Option<bool> {
    let role = DOMAIN_KINDS[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    let nr = cpu.regs.gpr[0];
    let arg = cpu.regs.gpr[5];
    // A private worker snapshots only the caller's thread context.
    // Other threads stay in the parent during the exec handoff.
    let fork_vm_vfork = nr == 58
        && guest_memory_layout::LAUNCH.has_fork_pool()
        && (matches!(role, DomainKind::Process(LaunchGrants::EXEC_GROUP) | DomainKind::Process(LaunchGrants { fork_vm: Some(_), .. }))
            || role == DomainKind::Process(LaunchGrants::APPLICATION) && guest_memory_layout::APPLICATION_CHILDREN != 0)
        && !group.vfork_active();
    if handle_vfork_exec(group, cpu, id, thread_index, (nr, arg), started, fork_vm_vfork)? {
        return Some(true);
    }
    let clone_process = nr == 56 && matches!(arg, 17 | 0x0120_0011) && cpu.regs.gpr[4] == 0;
    if guest_memory_layout::FORK_VM_COUNT != 0
        && (nr == 57 || clone_process || fork_vm_vfork)
        && (guest_memory_layout::LAUNCH.has_fork_pool()
            && role.image_budget().is_some()
            || role == DomainKind::Process(LaunchGrants::APPLICATION)
                && (guest_memory_layout::APPLICATION_CHILDREN != 0
                    || nr == 57
                    || handoff(vm_index(id)).lease.state() == ForkState::ExecutingChild)
            || role == DomainKind::Process(LaunchGrants::EXEC_GROUP)
                && (guest_memory_layout::APPLICATION_CHILDREN != 0
                    || nr == 57
                    || handoff(vm_index(id)).group.has_exec_parent())
            || role == DomainKind::Process(LaunchGrants::FORK_GROUP) && handoff(vm_index(id)).group.has_exec_parent()
            || role.fork_vm_index().is_some())
    {
        // The parent lock keeps wait capacity stable across the entire search.
        // A different destination VM cannot free an unreaped exit record.
        if !group.can_track_child() {
            cpu.regs.gpr[0] = (-11i64) as u64;
            return Some(true);
        }
        let mut result = (-11i64) as u64;
        // Exec changes the generation flag but preserves the process.
        let parent_pid = match role {
            DomainKind::Process(LaunchGrants { fork_vm: Some(index), .. }) => {
                fork_vm_generation(index)? & !guest_memory_layout::EXEC_GENERATION
            }
            DomainKind::ResourceManager | DomainKind::Service | DomainKind::NicDriver
                | DomainKind::Process(_) => 0,
        };
        for (fork_vm, destination) in FORK_VMS.iter().map(|vm| &vm.threads).enumerate() {
            if !same_container(vm_index(id), ORIGINAL_VMS + fork_vm) {
                continue;
            }
            let owner = &FORK_VMS[fork_vm].parent;
            if !owner.claim(VmId(vm_index(id)), thread_group::ProcessId(parent_pid as i32)) {
                continue;
            }
            let vm = ORIGINAL_VMS + fork_vm;
            let _closed = VM_SCHEDULES[vm].translations.stop(start_application_processors::kick);
            result = destination
                .wait(|fork_group| {
                    if fork_group.live_mask() != 0 {
                        return Some((-11i64) as u64);
                    }
                    initialize_image(vm, guest_memory::launch_packet_limits::MAIN, true)?;
                    group.fork_into(
                        ram,
                        fork_group,
                        &RAM[vm],
                        &cpu.regs,
                        (nr == 56 && arg == 0x0120_0011).then_some(cpu.regs.gpr[9] as usize),
                        thread_group::ForkTarget::ForkVm(fork_vm),
                    )
                })
                .unwrap_or((-12i64) as u64);
            if result as i64 > 0 {
                FORK_VMS[fork_vm].tree.store(process_tree(vm_index(id)), Ordering::Release);
                if fork_vm_vfork {
                    group.wait_for_fork_vm_exec()?;
                }
                if DIAGNOSTIC {
                    let image_kind = FORK_VMS[fork_vm].image.load(Ordering::Relaxed);
                    RAM[1].write(
                        fork_vm_report(fork_vm),
                        &[0; guest_memory_layout::FORK_VM_REPORT_SIZE],
                    );
                    RAM[1].write(fork_vm_report(fork_vm), &(result as u32).to_le_bytes());
                    RAM[1].write(fork_vm_report(fork_vm) + 4, &image_kind.to_le_bytes());
                }
                let queue = QUEUE_BASES[vm];
                VCPU_SCHEDULES[queue].admission.set_context_ready(true);
                BELLS.ring(queue);
                break;
            }
            owner.release();
        }
        cpu.regs.gpr[0] = result;
        return Some(true);
    }
    if LAUNCH.auxiliary.has_fork_group()
        && matches!(role, DomainKind::Process(LaunchGrants::APPLICATION) | DomainKind::Process(LaunchGrants::EXEC_GROUP))
        && nr == 56
        && arg == 0x0120_0011
        && cpu.regs.gpr[4] == 0
    {
        cpu.regs.gpr[0] = fork_child(group, id, &cpu.regs)?;

        return Some(true);
    }
    Some(false)
}

fn handle_placement_call(
    group: &mut thread_group::ThreadGroup,
    cpu: &mut vmx::VirtualCpu,
    id: usize,
) -> Option<bool> {
    let role = DOMAIN_KINDS[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    let nr = cpu.regs.gpr[0];
    let arg = cpu.regs.gpr[5];
    if nr == forwarded_linux_syscalls::GETCPU {
        cpu.regs.gpr[0] = forwarded_linux_syscalls::getcpu(
            ram,
            arg as usize,
            cpu.regs.gpr[4] as usize,
            (id - QUEUE_BASES[vm_index(id)]) as u32,
        );
        return Some(true);
    }
    if nr == forwarded_linux_syscalls::SCHED_GETAFFINITY {
        cpu.regs.gpr[0] = group.get_affinity(
            ram,
            arg as i32,
            cpu.regs.gpr[4] as usize,
            cpu.regs.gpr[3] as usize,
            if role.fork_vm_index().is_some() {
                (1 << guest_memory_layout::FORK_VM_VCPU_COUNT) - 1
            } else if matches!(
                role,
                DomainKind::Process(LaunchGrants::EXEC_GROUP) | DomainKind::Process(LaunchGrants::FORK_GROUP) | DomainKind::Process(LaunchGrants { image: Some(_), .. })
            ) {
                1
            } else {
                affinity(id)
            },
        );
        return Some(true);
    }
    Some(false)
}

fn syscall_errno(result: u64) -> u64 {
    let signed = result as i64;
    if (-4095..0).contains(&signed) { (-signed) as u64 } else { 0 }
}

fn trace_group_syscall(thread_index: usize, rip: usize, nr: u64, diagnostic_args: [u64; 3], result: u64) {
    let arg = diagnostic_args[0];
    let errno = syscall_errno(result);
    let start =
        guest_memory_layout::TEST_REPORT + guest_memory_layout::REPORT_CORE_CALLS + thread_index * 16;
    let detail = match nr {
        202 => (arg as u32 as u64) | ((diagnostic_args[1] & 0xffff) << 32),
        56 | 61 | 0 | 1 | 3 | 7 | 23 | 232 | 271 | 281 => arg & 0xffff_ffff,
        _ => 0,
    };
    let site = (rip as u32 as u64) | ((nr & 0xffff) << 32) | (errno << 48);
    RAM[1].write(start, &site.to_le_bytes());
    RAM[1].write(start + 8, &detail.to_le_bytes());
}

fn trace_fork_syscall(fork_vm: usize, nr: u64, result: u64) {
    let seq = FORK_VMS[fork_vm].trace_sequence.fetch_add(1, Ordering::Relaxed);
    let errno = syscall_errno(result);
    let record = ((seq + 1) << 32) | (errno << 16) | (nr & 0xffff);
    let offset = guest_memory_layout::REPORT_FORK_VM_CALLS
        + fork_vm * guest_memory_layout::FORK_VM_CALL_BYTES
        + (seq as usize % (guest_memory_layout::FORK_VM_CALL_BYTES / 8)) * 8;
    RAM[1].write(
        guest_memory_layout::TEST_REPORT + offset,
        &record.to_le_bytes(),
    );
    RAM[1].write(fork_vm_report(fork_vm) + 8, &nr.to_le_bytes());
    RAM[1].write(fork_vm_report(fork_vm) + 16, &result.to_le_bytes());
}

fn trace_process_syscall(role: DomainKind, nr: u64, result: u64) {
    if matches!(role, DomainKind::Process(LaunchGrants::EXEC_GROUP) | DomainKind::Process(LaunchGrants::FORK_GROUP) | DomainKind::Process(LaunchGrants { fork_vm: Some(_), .. }))
        && matches!(nr, 33 | 56 | 58 | 59 | 60 | 61 | 80 | 231 | 247 | 293 | 435)
    {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let start = guest_memory_layout::TEST_REPORT
            + guest_memory_layout::REPORT_PROCESS
            + (sequence as usize % 16) * 16;
        let process = match role {
            DomainKind::Process(LaunchGrants::EXEC_GROUP) => 1,
            DomainKind::Process(LaunchGrants { fork_vm: Some(index), .. }) => 2 + index as u64,
            DomainKind::ResourceManager | DomainKind::Service | DomainKind::NicDriver
                | DomainKind::Process(_) => 0,
        };
        let label = ((sequence + 1) << 32) | (process << 16) | (nr & 0xffff);
        RAM[1].write(start, &label.to_le_bytes());
        RAM[1].write(start + 8, &result.to_le_bytes());
    }
}

fn trace_allocation(ram: &GuestRam, role: DomainKind, nr: u64, diagnostic_args: [u64; 3], result: u64) {
    let arg = diagnostic_args[0];
    let report = guest_memory_layout::TEST_REPORT;
    if let Some(fork_vm) = role.fork_vm_index() {
        if (nr == 9 && (result as i64) < 0) || (nr == 12 && arg != 0 && result != arg) {
            let start = report
                + guest_memory_layout::REPORT_ALLOCATION_FAILURES
                + fork_vm * guest_memory_layout::ALLOCATION_FAILURE_BYTES;
            let values = [
                nr,
                diagnostic_args[0],
                diagnostic_args[1],
                diagnostic_args[2],
                result,
            ];
            for (i, value) in values
                .into_iter()
                .chain(ram.allocation_stats()[1..].iter().map(|v| *v as u64))
                .enumerate()
            {
                RAM[1].write(start + i * 8, &value.to_le_bytes());
            }
        }
    }
    if nr == 9 && result as i64 == -12 {
        for (i, value) in ram.allocation_stats().into_iter().enumerate() {
            RAM[1].write(report + 328 + i * 8, &value.to_le_bytes());
        }
    }
    if let Some(index) = [9, 10, 56, 158].iter().position(|&x| x == nr) {
        for (i, value) in diagnostic_args
            .into_iter()
            .chain([result])
            .enumerate()
        {
            RAM[1].write(report + 200 + index * 32 + i * 8, &value.to_le_bytes());
        }
    }
}

fn trace_thread_syscall(thread_index: usize, nr: u64, result: u64) {
    let report = guest_memory_layout::TEST_REPORT;
    let trace = report + 96 + thread_index * 16;
    RAM[1].write(trace, &nr.to_le_bytes());
    RAM[1].write(trace + 8, &result.to_le_bytes());
    if result == (-38i64) as u64 {
        static UNSUPPORTED_SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let seq = UNSUPPORTED_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let record = ((seq + 1) << 32) | u64::from(nr as u32);
        RAM[1].write(
            report + guest_memory_layout::REPORT_UNSUPPORTED + (seq as usize % 16) * 8,
            &record.to_le_bytes(),
        );
        let mut seen = [0];
        RAM[1].read(report, &mut seen);
        if seen == [0] {
            RAM[1].write(report + 1, &(nr as u32).to_le_bytes());
            RAM[1].write(report + 5, &(-38i32).to_le_bytes());
            RAM[1].write(report, &[1]);
        }
    }
}

pub(super) fn handle_syscall_exit(
    cpu: &mut vmx::VirtualCpu,
    id: usize,
    thread_index: usize,
    rip: usize,
    started: bool,
    exclusive: Option<cpu_rendezvous::RendezvousPermit<'_>>,
) -> Option<()> {
    let current_vm = vm_index(id);
    let role = DOMAIN_KINDS[current_vm];
    let is_auxiliary_process = role.uses_guest_kernel() && role != DomainKind::Process(LaunchGrants::APPLICATION);
    let ram = &RAM[current_vm];
    let threads = thread_group(current_vm);
    if PROFILE {
        EXIT_PAGES[id].syscall(cpu.regs.gpr[0]);
    }
    let next = rip.checked_add(2)? as u64;
    cpu.regs.gpr[2] = next; // RCX and R11 are clobbered by Linux SYSCALL.
    cpu.regs.gpr[10] = vmx::read(vmcs_fields::GUEST_RFLAGS)?;
    vmx::resume_syscall(next)?;
    let nr = cpu.regs.gpr[0];
    if LAUNCH.monitor_serial && role.uses_guest_kernel() {
        static CALLS: AtomicU64 = AtomicU64::new(0);
        let sample = CALLS.fetch_add(1, Ordering::Relaxed) + 1;
        if sample <= 64 || sample.is_power_of_two() {
            serial_progress_log::record(b"syscall", current_vm, nr as u32);
        }
    }
    let arg = cpu.regs.gpr[5];
    if nr == 62
        && guest_memory_layout::FORK_VM_COUNT != 0
        && (matches!(cpu.regs.gpr[4], 0 | 9) || thread_group::signal_tag(cpu.regs.gpr[4]).is_some())
        && matches!(
            role,
            DomainKind::Process(LaunchGrants::APPLICATION)
                | DomainKind::Process(LaunchGrants::EXEC_GROUP)
                | DomainKind::Process(LaunchGrants::FORK_GROUP)
                | DomainKind::Process(LaunchGrants { fork_vm: Some(_), .. })
                | DomainKind::Process(LaunchGrants { image: Some(_), .. })
        )
    {
        cpu.regs.gpr[0] = signal_fork_vm(vm_index(id), arg, cpu.regs.gpr[4]) as u64;
        return Some(());
    }
    let diagnostic_args = [arg, cpu.regs.gpr[4], cpu.regs.gpr[3]];
    // A sibling may have retired the group while this exit waited for
    // the lock. Its syscall argument is not another process exit code.
    let mut stale = false;
    let alive = threads.wait(|group| {
        if !group.select_live(thread_index, thread_group::ThreadId(cpu.generation)) {
            stale = true;
            return Some(false);
        }
        // A declined exec can still be a vfork handoff. All other declined
        // calls fall through to the thread group and then the service.
        let handled = match nr {
            59 | 89 if handle_image_call(group, cpu, id, thread_index, rip)? => true,
            56..=60 | 231 | 435 => handle_process_call(group, cpu, id, thread_index, started)?,
            forwarded_linux_syscalls::GETCPU | forwarded_linux_syscalls::SCHED_GETAFFINITY =>
                handle_placement_call(group, cpu, id)?,
            _ => false,
        };
        if handled {
            return Some(true);
        }
        if let Some(ret) = group.call(ram, &mut cpu.regs) {
            if PROFILE && nr == 202 {
                EXIT_PAGES[id].futex_result(cpu.regs.gpr[4], cpu.regs.gpr[9] != 0, ret);
            }
            cpu.regs.gpr[0] = ret;
            publish_syscall_effects(group, id, nr, ret, is_auxiliary_process);
            return Some(true);
        }
        let alive = group.forward_syscall(ram, &mut cpu.regs)?;
        cpu.spin_reply = group.syscall().waiting_endpoint_index();
        if cpu.spin_reply.is_some() && ram.rpc_endpoints().service_wait.notify() {
            BELLS.tick();
        }
        if !alive {
            retire_process(group, id, nr, arg, is_auxiliary_process)?;
        }
        Some(alive)
    })?;
    if stale {
        return Some(());
    }
    if DIAGNOSTIC && role == DomainKind::Process(LaunchGrants::FORK_GROUP) {
        trace_group_syscall(thread_index, rip, nr, diagnostic_args, cpu.regs.gpr[0]);
    }
    if !alive {
        serial_progress_log::record(b"exit", vm_index(id), arg as u32);
        report_exit(role, false, u32::from(arg as u8), 0);
    }
    if DIAGNOSTIC {
        if let Some(fork_vm) = role.fork_vm_index() {
            trace_fork_syscall(fork_vm, nr, cpu.regs.gpr[0]);
        }
        trace_process_syscall(role, nr, cpu.regs.gpr[0]);
    }
    if matches!(nr, 9 | 10 | 11 | 12 | 28) {
        check_tables(vm_index(id));
    }
    if let Some(fork_vm) = role.fork_vm_index() {
        if !alive {
            stop_fork_vm_vcpus(fork_vm);
            drop(exclusive);
            publish_fork_vm_termination(fork_vm, thread_group::ProcessTermination::Exit(arg as u8))?;
            return Some(());
        }
    }
    if !alive && role == DomainKind::Process(LaunchGrants::APPLICATION) && guest_memory_layout::FORK_VM_COUNT != 0 {
        let page = ram.rpc_endpoints().socket_endpoint(0)?.socket_control();
        let pid = page.service_generation.load(Ordering::Acquire).max(1);
        page.exited_generation.store(pid, Ordering::Release);
    }
    if !alive && role == DomainKind::Process(LaunchGrants::FORK_GROUP) {
        if handoff(vm_index(id)).group.has_exec_parent() {
            let VmId(exec) = reserved_process(vm_index(id), LaunchGrants::EXEC_GROUP)?;
            thread_group(exec).wait(|parent| {
                ram.rpc_endpoints()
                    .socket_endpoint(3)?
                    .socket_control()
                    .vfork_generation
                    .store(0, Ordering::Release);
                parent.child_exited(arg as u8);
                handoff(vm_index(id)).group.retire();
                Some(())
            })?;
        } else {
            handoff(vm_index(id)).group.retire();
            THREADS.wait(|parent| parent.child_exited(arg as u8));
        }
        return Some(());
    }
    if !alive {
        cpu.alive = false;
    }
    if DIAGNOSTIC {
        trace_completion(cpu, id, thread_index, nr, diagnostic_args, alive)?;
    }
    Some(())
}

fn publish_syscall_effects(group: &thread_group::ThreadGroup, id: usize, nr: u64, ret: u64, is_auxiliary_process: bool) {
    let role = DOMAIN_KINDS[vm_index(id)];
    // WAIT returns zero when queued. Only a positive WAKE
    // result changed another slot. Exit may clear a child TID.
    // A successful tgkill may replace even an indefinite
    // wait with EINTR. Recheck before releasing the group.
    if nr == 60 || (nr == 234 && ret == 0) || (nr == 202 && (ret as i64) > 0) {
        if is_auxiliary_process {
            wake_finished_futex(group, id);
        } else if nr == 202 {
            let mut wake_mask = group.last_futex_wake();
            while wake_mask != 0 {
                let peer = LINUX_ID + wake_mask.trailing_zeros() as usize;
                if peer < FORK_VM_QUEUE_BASE {
                    wake_finished_futex(group, peer);
                }
                wake_mask &= wake_mask - 1;
            }
        } else {
            for peer in LINUX_ID..FORK_VM_QUEUE_BASE {
                wake_finished_futex(group, peer);
            }
        }
    }
    if matches!(nr, 56 | 60 | 435) {
        if role.fork_vm_index().is_some() {
            publish_fork_vm_helpers(vm_index(id), group);
        } else if !is_auxiliary_process {
            publish_thread_contexts(group);
        }
    }
}

fn retire_process(group: &mut thread_group::ThreadGroup, id: usize, nr: u64, arg: u64, is_auxiliary_process: bool) -> Option<()> {
    let ram = &RAM[vm_index(id)];
    if LAUNCH.auxiliary.restart_status().map(u64::from) == Some(arg)
        && id == LINUX_ID
        && nr == 231
        && group.live_mask() == 1
        && handoff(vm_index(id)).lease.state() == ForkState::Idle
        && reserved_process(vm_index(id), LaunchGrants::FORK_GROUP)
            .is_some_and(|VmId(fork)| thread_group(fork).wait(|g| g.live_mask() == 0))
    {
        RESTART_REQUESTED.store(true, Ordering::Release);
    }
    for (peer, endpoint) in group.live_endpoints() {
        let vcpu = if is_auxiliary_process { id } else { LINUX_ID + peer };
        ram.rpc_endpoints()
            .socket_endpoint(endpoint)?
            .own
            .waiting_for_reply
            .store(0, Ordering::Relaxed);
        ram.rpc_endpoints().set_clock(endpoint, false);
        VCPU_SCHEDULES[vcpu].futex.clear();
    }
    VM_SCHEDULES[vm_index(id)].exit_code.store(u32::from(arg as u8), Ordering::Release);
    ram.release_shared();
    group.retire_group();
    if !is_auxiliary_process {
        publish_thread_contexts(group);
    }
    Some(())
}

fn trace_completion(cpu: &vmx::VirtualCpu, id: usize, thread_index: usize, nr: u64, diagnostic_args: [u64; 3], alive: bool) -> Option<()> {
    let role = DOMAIN_KINDS[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    let arg = diagnostic_args[0];
    let is_auxiliary_process = role.uses_guest_kernel() && role != DomainKind::Process(LaunchGrants::APPLICATION);
    let result = cpu.regs.gpr[0];
    trace_allocation(ram, role, nr, diagnostic_args, result);
    let index = if is_auxiliary_process {
        guest_memory_layout::BASE_THREAD_CAPACITY - 1
    } else {
        thread_index
    };
    trace_thread_syscall(index, nr, result);
    let report = guest_memory_layout::TEST_REPORT;
    if !alive {
        if role == DomainKind::Process(LaunchGrants::APPLICATION) {
            let ms = elapsed_ms()?
                .saturating_add(1)
                .saturating_sub(RUN_START.load(Ordering::Relaxed));
            RAM[1].write(
                report + guest_memory_layout::REPORT_RUNTIME,
                &ms.to_le_bytes(),
            );
        }
        RAM[1].write(report + 10, &(arg as u32).to_le_bytes());
        RAM[1].write(report + 9, &[1]);
    }
    Some(())
}
