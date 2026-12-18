// SPDX-License-Identifier: GPL-2.0-only
//! Fork and exec handoffs between reserved process groups.
use super::{
    BELLS, COMPONENTS, ComponentKind, EXEC_GROUP_THREADS, handoff,
    FORK_THREADS, ForkState, LAUNCH, MonitorLock, Ordering, ProcessGrants,
    QUEUE_BASES, RAM, VM_SCHEDULES, VmId, exec_arguments, guest_memory, guest_memory_layout,
    initialize_image, reserved_process, same_container, start_application_processors, thread_group,
    vm_index, vmx,
};

pub(super) fn fork_child(
    group: &mut thread_group::ThreadGroup,
    id: usize,
    regs: &vmx::GuestRegisters,
) -> Option<u64> {
    let role = COMPONENTS[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    let from_exec_group = role == ComponentKind::Process(ProcessGrants::EXEC_GROUP);
    let owner = handoff(vm_index(id)).lease.state();
    let Some(VmId(fork)) = reserved_process(vm_index(id), ProcessGrants::FORK_GROUP) else {
        return Some((-11i64) as u64);
    };
    let ret = if !same_container(vm_index(id), fork)
        || (from_exec_group && owner != ForkState::ExecutingChild)
        || (!from_exec_group && owner == ForkState::ExecutingChild)
        || handoff(vm_index(id)).group.has_exec_parent()
    {
        (-11i64) as u64
    } else {
        let _stopped = VM_SCHEDULES[fork].translations.stop(start_application_processors::kick);
        FORK_THREADS.wait(|fork_group| {
            if fork_group.live_mask() != 0 {
                return Some((-11i64) as u64);
            }
            if handoff(vm_index(id)).group.uses_exec_image() != from_exec_group {
                handoff(vm_index(id)).group.select_image(from_exec_group);
                initialize_image(fork, guest_memory::launch_packet_limits::MAIN, true)?;
            }
            let ret = group.fork_into(
                ram,
                fork_group,
                &RAM[fork],
                regs,
                Some(regs.gpr[9] as usize),
                if from_exec_group {
                    thread_group::ForkTarget::Vfork
                } else {
                    thread_group::ForkTarget::Fork
                },
            )?;
            if (ret as i64) > 0 {
                handoff(vm_index(id)).group.publish();
                BELLS.ring(QUEUE_BASES[fork]);
            }
            Some(ret)
        })?
    };
    Some(ret)
}

// True if the reserved subprocess path consumed the syscall.
pub(super) fn handle_vfork_exec(
    group: &mut thread_group::ThreadGroup,
    cpu: &mut vmx::VirtualCpu,
    id: usize,
    thread_index: usize,
    call: (u64, u64),
    started: bool,
    fork_vm_vfork: bool,
) -> Option<bool> {
    let (nr, arg) = call;
    let role = COMPONENTS[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    // An independently started primary has an idle exec VM. The
    // manager owns that slot in health-gated deployments.
    let is_application_exec = LAUNCH.container
        && !guest_memory_layout::EXEC_AFTER_LISTEN
        && role == ComponentKind::Process(ProcessGrants::APPLICATION)
        && thread_index == 0;
    if is_application_exec || LAUNCH.auxiliary.has_fork_group() && matches!(role, ComponentKind::Process(ProcessGrants::FORK_GROUP) | ComponentKind::Process(ProcessGrants::APPLICATION)) {
        if nr == 59
            && guest_memory_layout::EXEC_CHILD
            && role == ComponentKind::Process(ProcessGrants::FORK_GROUP)
            && !group.vfork_active()
        {
            if handoff(vm_index(id)).group.has_exec_parent() {
                return exec_from_fork_group(group, cpu, vm_index(id), thread_index, arg);
            }
            return exec_fork_child(group, cpu, id, started, arg);
        }
        if nr == 59 && guest_memory_layout::EXEC_CHILD && group.vfork_active() {
            return exec_vfork_child(group, cpu, id, started, arg, is_application_exec);
        }
        if group.vfork_active() && matches!(nr, 56 | 57 | 58 | 435) {
            cpu.regs.gpr[0] = (-11i64) as u64;
            return Some(true);
        }
        if (nr == 58 && !fork_vm_vfork) || (nr == 56 && arg == 0x4111) {
            let stack = if nr == 58 { 0 } else { cpu.regs.gpr[4] };
            if !handoff(vm_index(id)).lease.claim(ForkState::Vforking(id)) {
                cpu.regs.gpr[0] = (-11i64) as u64;
            } else {
                cpu.regs.gpr[0] = group.vfork(ram, &mut cpu.regs, stack)?;
                if cpu.regs.gpr[0] != 0 {
                    handoff(vm_index(id)).lease.cancel();
                }
            }
            return Some(true);
        }
        if matches!(nr, 60 | 231) && group.exit_vfork(ram, &mut cpu.regs, arg as u8)? {
            handoff(vm_index(id)).lease.cancel();
            return Some(true);
        }
    }
    Some(false)
}

fn exec_from_fork_group(
    group: &mut thread_group::ThreadGroup,
    cpu: &mut vmx::VirtualCpu,
    vm: usize,
    thread_index: usize,
    arg: u64,
) -> Option<bool> {
    let ram = &RAM[vm];
    // This handoff installs a fresh leader VMCS. Only the
    // single surviving thread after fork can use it.
    if thread_index != 0 || group.live_mask() != 1 {
        cpu.regs.gpr[0] = (-11i64) as u64;
        return Some(true);
    }
    static CAPTURE: MonitorLock<exec_arguments::ExecArguments> = MonitorLock::new(exec_arguments::ExecArguments::new());
    CAPTURE.wait(|args| {
        if let Err(errno) = args.capture(
            ram,
            guest_memory::workload::EXEC_PROGRAM_PATH.as_bytes(),
            arg as usize,
            [cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize],
        ) {
            cpu.regs.gpr[0] = (-i64::from(errno)) as u64;
            return Some(true);
        }
        let mut ids = [0; 8];
        ram.read(ram.process_ids_address(0), &mut ids).then_some(())?;
        let ids = u64::from_ne_bytes(ids);
        initialize_image(vm, guest_memory::launch_packet_limits::EXEC, true)?;
        args.install(ram, ids).ok()?;
        group.reset_exec_signal_stack();
        for thread_index in 1..guest_memory_layout::CORE_THREADS {
            group.admit_thread(thread_index)?;
        }
        ram.rpc_endpoints()
            .socket_endpoint(guest_memory_layout::core_thread_endpoint_index(0))?
            .socket_control()
            .vfork_generation
            .store(
                ids as u32 | guest_memory_layout::EXEC_GENERATION,
                Ordering::Release,
            );
        handoff(vm).exec_pid.store(ids as u32, Ordering::Release);
        Some(true)
    })
}

fn exec_fork_child(
    group: &mut thread_group::ThreadGroup,
    cpu: &mut vmx::VirtualCpu,
    id: usize,
    started: bool,
    arg: u64,
) -> Option<bool> {
    let Some(VmId(exec_vm)) = reserved_process(vm_index(id), ProcessGrants::EXEC_GROUP) else {
        cpu.regs.gpr[0] = (-11i64) as u64;
        return Some(true);
    };
    let ram = &RAM[vm_index(id)];
    if !same_container(vm_index(id), exec_vm) || started || !handoff(vm_index(id)).lease.claim(ForkState::ExecutingChild) {
        cpu.regs.gpr[0] = (-11i64) as u64;
        return Some(true);
    }
    let mut ids = [0; 8];
    ram.read(ram.process_ids_address(0), &mut ids).then_some(())?;
    let ids = u64::from_le_bytes(ids);
    if let Err(errno) = exec_arguments::prepare(
        ram,
        &RAM[exec_vm],
        guest_memory::workload::EXEC_PROGRAM_PATH.as_bytes(),
        arg as usize,
        [cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize],
        ids,
    ) {
        handoff(vm_index(id)).lease.cancel();
        cpu.regs.gpr[0] = (-i64::from(errno)) as u64;
    } else {
        let table = group.syscall().endpoint_index();
        EXEC_GROUP_THREADS.wait(|exec| exec.syscall().select_file_table(table))?;
        ram.release_shared();
        group.retire_group();
        ram.rpc_endpoints()
            .socket_endpoint(0)?
            .socket_control()
            .fork_generation
            .store(
                ids as u32 | guest_memory_layout::EXEC_GENERATION,
                Ordering::Release,
            );
        handoff(vm_index(id)).lease.start();
        BELLS.tick();
    }
    Some(true)
}

fn exec_vfork_child(
    group: &mut thread_group::ThreadGroup,
    cpu: &mut vmx::VirtualCpu,
    id: usize,
    started: bool,
    arg: u64,
    is_application_exec: bool,
) -> Option<bool> {
    let Some(VmId(exec_vm)) = reserved_process(vm_index(id), ProcessGrants::EXEC_GROUP) else {
        cpu.regs.gpr[0] = (-11i64) as u64;
        return Some(true);
    };
    let ram = &RAM[vm_index(id)];
    let result = if started || !same_container(vm_index(id), exec_vm) {
        Err(11)
    } else {
        let mut ids = [0; 8];
        ram.read(ram.process_ids_address(0), &mut ids).then_some(())?;
        exec_arguments::prepare(
            ram,
            &RAM[exec_vm],
            guest_memory::workload::EXEC_PROGRAM_PATH.as_bytes(),
            arg as usize,
            [cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize],
            u64::from_ne_bytes(ids),
        )
    };
    if let Err(errno) = result {
        cpu.regs.gpr[0] = (-i64::from(errno)) as u64;
    } else {
        if is_application_exec {
            // The exec endpoint is distinct from the inherited file table.
            EXEC_GROUP_THREADS.wait(|exec| {
                exec.syscall()
                    .select_file_table(guest_memory_layout::SUBPROCESS_TABLE)
            })?;
        }
        group.begin_exec(ram, &mut cpu.regs)?;
        handoff(vm_index(id)).lease.start();
        BELLS.tick();
    }
    Some(true)
}
