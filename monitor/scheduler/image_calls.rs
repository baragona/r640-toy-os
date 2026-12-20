// SPDX-License-Identifier: GPL-2.0-only
//! Resolve process executable grants and install validated replacement images.
use super::{
    AtomicU32, AtomicUsize, DOMAIN_KINDS, DomainKind, DIAGNOSTIC, FORK_VMS,
    MonitorLock, Ordering, LaunchGrants, RAM, VM_SCHEDULES,
    exec_arguments, fork_vm_report, guest_memory, guest_memory_layout, initialize_elf,
    is_application_fork_vm, process_image, publish_fork_vm_helpers, thread_group, vm_index, vmx,
};

// Staging spans replacement of the entire address space. Serialize only
// callers replacing the same VM, even when several VMs exec concurrently.
static EXEC_ARGUMENTS: [MonitorLock<exec_arguments::ExecArguments>; super::VM_COUNT] =
    [const { MonitorLock::new(exec_arguments::ExecArguments::new()) }; super::VM_COUNT];

pub(super) fn handle_image_call(
    group: &mut thread_group::ThreadGroup,
    cpu: &mut vmx::VirtualCpu,
    id: usize,
    thread_index: usize,
    rip: usize,
) -> Option<bool> {
    let domain_kind = DOMAIN_KINDS[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    let nr = cpu.regs.gpr[0];
    let arg = cpu.regs.gpr[5];
    // A vfork child borrows its parent's memory until the handoff.
    // Replacing that address space in place would destroy the parent.
    if domain_kind == DomainKind::Process(LaunchGrants::APPLICATION) && group.vfork_active() {
        return Some(false);
    }
    let image = resolve_image(domain_kind);
    let image_exec = exec_target(vm_index(id), image, group.syscall().file_table());
    let (grants, initial) = executable_paths(domain_kind, image);
    if let (Some((executable, _, _)), 89) = (image_exec, nr) {
        let path = grants
            .get(executable.load(Ordering::Relaxed))
            .copied()
            .or_else(|| core::str::from_utf8(initial).ok())?;
        if let Some(result) = exec_arguments::read_exe_link(
            ram,
            arg as usize,
            cpu.regs.gpr[4] as usize,
            cpu.regs.gpr[3] as usize,
            path,
        ) {
            cpu.regs.gpr[0] = result as u64;
            return Some(true);
        }
    }
    if let (Some(target), 59) = (image_exec, nr) {
        let exec = ImageExec { target, grants, initial };
        return exec.replace(group, cpu, id, thread_index, rip);
    }
    handle_fork_image(group, cpu, id)
}

fn resolve_image(domain_kind: DomainKind) -> Option<&'static super::ProcessImage> {
    match domain_kind {
        DomainKind::Process(LaunchGrants { image: Some(grant), .. }) =>
            Some(process_image(grant.layout_index)),
        DomainKind::Process(LaunchGrants { fork_vm: Some(index), .. }) if !is_application_fork_vm(index) =>
            Some(process_image(guest_memory_layout::fork_vm_bank(index))),
        DomainKind::ResourceManager | DomainKind::Service | DomainKind::NicDriver
            | DomainKind::Process(_) => None,
    }
}

type ExecTarget = (&'static AtomicUsize, &'static AtomicU32, usize);

fn exec_target(
    vm: usize,
    image: Option<&'static super::ProcessImage>,
    file_table: usize,
) -> Option<ExecTarget> {
    match DOMAIN_KINDS[vm] {
        DomainKind::Process(LaunchGrants::APPLICATION)
            if guest_memory_layout::LAUNCH.container
                && !guest_memory_layout::LAUNCH.auxiliary.has_fork_group()
                && file_table == 0 =>
        {
            Some((&VM_SCHEDULES[vm].executable, &VM_SCHEDULES[vm].exec_generation, 0))
        }
        // A manager-launched health check retains its fixed command.
        DomainKind::Process(LaunchGrants::EXEC_GROUP)
            if guest_memory_layout::LAUNCH.container
                && !guest_memory_layout::LAUNCH.auxiliary.has_fork_group()
                && guest_memory_layout::EXEC_THREADS == 1
                && !guest_memory_layout::EXEC_AFTER_LISTEN
                && file_table == guest_memory_layout::SUBPROCESS_TABLE =>
        {
            Some((
                &VM_SCHEDULES[vm].executable,
                &VM_SCHEDULES[vm].exec_generation,
                guest_memory_layout::exec_thread_endpoint_index(0),
            ))
        }
        DomainKind::Process(LaunchGrants { image: Some(grant), .. }) if grant.can_exec => {
            let image = image?;
            Some((&image.executable, &image.exec_pid, 0))
        }
        DomainKind::Process(LaunchGrants { fork_vm: Some(fork_vm), .. }) if guest_memory_layout::LAUNCH.has_fork_pool() => Some((
            &FORK_VMS[fork_vm].executable,
            &FORK_VMS[fork_vm].exec_pid,
            guest_memory_layout::fork_vm_endpoint_index(guest_memory_layout::local_fork_vm(fork_vm)),
        )),
        DomainKind::ResourceManager | DomainKind::Service | DomainKind::NicDriver
            | DomainKind::Process(_) => None,
    }
}

fn executable_paths(
    domain_kind: DomainKind,
    image: Option<&'static super::ProcessImage>,
) -> (&'static [&'static str], &'static [u8]) {
    match image {
        Some(image) => (
            image.programs,
            image.initial_path(),
        ),
        None if domain_kind == DomainKind::Process(LaunchGrants::EXEC_GROUP) => (
            guest_memory::workload::EXECUTABLES,
            guest_memory::workload::EXEC_PROGRAM_PATH.as_bytes(),
        ),
        None if domain_kind == DomainKind::Process(LaunchGrants::APPLICATION)
            || domain_kind.fork_vm_index().is_some_and(is_application_fork_vm) => (
            guest_memory::workload::EXECUTABLES,
            guest_memory::workload::EXECUTABLE_PATH,
        ),
        None => (&[][..], &[][..]),
    }
}

struct ImageExec {
    target: ExecTarget,
    grants: &'static [&'static str],
    initial: &'static [u8],
}

impl ImageExec {
    fn replace(self, group: &mut thread_group::ThreadGroup, cpu: &mut vmx::VirtualCpu, id: usize, thread_index: usize, rip: usize) -> Option<bool> {
        let Self { target: (executable, exec_pid, endpoint_index), grants, initial } = self;
        let domain_kind = DOMAIN_KINDS[vm_index(id)];
        let ram = &RAM[vm_index(id)];
        let arg = cpu.regs.gpr[5];
        let fork_vm = domain_kind.fork_vm_index().is_some() && guest_memory_layout::FORK_VM_VCPU_COUNT == 1;
        if thread_index != 0 || (!fork_vm && group.live_mask() != 1) {
            cpu.regs.gpr[0] = (-11i64) as u64;
            return Some(true);
        }
        EXEC_ARGUMENTS[vm_index(id)].wait(|args| {
            let current = grants
                .get(executable.load(Ordering::Relaxed))
                .map(|s| s.as_bytes())
                .unwrap_or(initial);
            let mut directory = [0; 255];
            let cwd = if fork_vm {
                ram.rpc_endpoints()
                    .socket_endpoint(endpoint_index)?
                    .peer
                    .exec_cwd(&mut directory)
            } else {
                &[]
            };
            let vectors = [cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize];
            let script = group.syscall().take_script(|path, header| {
                args.capture_script(ram, grants, path, header, vectors)
            });
            let target = script.unwrap_or_else(|| {
                args.capture_program(ram, grants, current, cwd, arg as usize, vectors)
            });
            let index = match target {
                Ok(index) => index,
                // Only an idle single-threaded worker can retry without
                // a sibling changing the address space during lookup.
                Err(2) if script.is_none() && fork_vm && group.live_mask() == 1 => {
                    match group
                        .syscall()
                        .request_script(ram, arg as usize, rip as u64)
                    {
                        Ok(()) => {
                            cpu.spin_reply = group.syscall().waiting_endpoint_index();
                            if ram.rpc_endpoints().service_wait.notify() { super::BELLS.tick(); }
                        }
                        Err(errno) => cpu.regs.gpr[0] = (-i64::from(errno)) as u64,
                    }
                    return Some(true);
                }
                Err(errno) => {
                    cpu.regs.gpr[0] = (-i64::from(errno)) as u64;
                    return Some(true);
                }
            };
            let (index, image) = match args.executable(grants, ram.image_files(), index) {
                Ok(target) => target,
                Err(errno) => {
                    cpu.regs.gpr[0] = (-i64::from(errno)) as u64;
                    return Some(true);
                }
            };
            let mut ids = [0; 8];
            ram.read(ram.process_ids_address(0), &mut ids).then_some(())?;
            let ids = u64::from_le_bytes(ids);
            // Only a single-vCPU worker is guaranteed quiescent here.
            // Keep siblings intact until the image and arguments validate.
            if fork_vm && !group.retire_exec_siblings() {
                cpu.regs.gpr[0] = (-11i64) as u64;
                return Some(true);
            }
            initialize_elf(
                vm_index(id),
                guest_memory::launch_packet_limits::EXEC,
                true,
                image,
            )?;
            args.install(ram, ids).ok()?;
            group.reset_exec_signal_stack();
            let generation = &ram
                .rpc_endpoints()
                .socket_endpoint(endpoint_index)?
                .socket_control()
                .fork_generation;
            if let Some(fork_vm) = domain_kind.fork_vm_index() {
                ram.rpc_endpoints()
                    .fork_vm_commands
                    .get(guest_memory_layout::local_fork_vm(fork_vm))?
                    .wait(|cmd| args.publish(ids as u32, cmd));
                // Publish the resolved interpreter, independent of argv[0].
                let program = u32::try_from(index).ok()?.checked_add(1)?;
                ram.rpc_endpoints()
                    .socket_endpoint(endpoint_index)?
                    .socket_control()
                    .fork_vm_program
                    .store(program, Ordering::Release);
                generation.store(
                    ids as u32 | guest_memory_layout::EXEC_GENERATION,
                    Ordering::Release,
                );
            } else {
                generation.fetch_add(1, Ordering::Release);
            }
            executable.store(index, Ordering::Relaxed);
            // Keep the live thread slot across exec. A vfork child has
            // its own Linux PID but uses the reserved slot's generation.
            exec_pid.store(cpu.generation, Ordering::Release);
            Some(true)
        })
    }
}

fn handle_fork_image(group: &mut thread_group::ThreadGroup, cpu: &mut vmx::VirtualCpu, id: usize) -> Option<bool> {
    let domain_kind = DOMAIN_KINDS[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    let nr = cpu.regs.gpr[0];
    let arg = cpu.regs.gpr[5];
    if let Some(fork_vm) = domain_kind.fork_vm_index() {
        if nr == 89 {
            let kind = FORK_VMS[fork_vm].image.load(Ordering::Relaxed);
            if let Some(&(path, _)) = guest_memory::workload::FORK_PROGRAMS.iter().find(|(_, tag)| *tag == kind) {
                if let Some(result) = exec_arguments::read_exe_link(
                    ram,
                    arg as usize,
                    cpu.regs.gpr[4] as usize,
                    cpu.regs.gpr[3] as usize,
                    path,
                ) {
                    cpu.regs.gpr[0] = result as u64;
                    return Some(true);
                }
            }
        }
        if nr == 59 {
            // Only named executables from the immutable package may replace a worker.
            return EXEC_ARGUMENTS[vm_index(id)].wait(|args| {
                // An image may re-exec its helper before replacing it with the target.
                for (path, image_kind) in guest_memory::workload::FORK_PROGRAMS {
                    let Some((_, image)) =
                        ram.image_files().iter().find(|(name, _)| *name == path)
                    else {
                        continue;
                    };
                    match args.capture(
                        ram,
                        path.as_bytes(),
                        arg as usize,
                        [cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize],
                    ) {
                        Err(2) => continue,
                        Err(errno) => {
                            cpu.regs.gpr[0] = (-i64::from(errno)) as u64;
                            return Some(true);
                        }
                        Ok(()) => {}
                    }
                    let mut ids = [0; 8];
                    ram.read(ram.process_ids_address(0), &mut ids).then_some(())?;
                    let ids = u64::from_le_bytes(ids);
                    // Validate the path and arguments before ending any siblings.
                    if !group.retire_exec_siblings() {
                        cpu.regs.gpr[0] = (-11i64) as u64;
                        return Some(true);
                    }
                    publish_fork_vm_helpers(vm_index(id), group);
                    initialize_elf(
                        vm_index(id),
                        guest_memory::launch_packet_limits::EXEC,
                        true,
                        image,
                    )?;
                    args.install(ram, ids).ok()?;
                    group.reset_exec_signal_stack();
                    ram.rpc_endpoints()
                        .socket_endpoint(guest_memory_layout::fork_vm_endpoint_index(
                            guest_memory_layout::local_fork_vm(fork_vm),
                        ))?
                        .socket_control()
                        .fork_generation
                        .store(
                            ids as u32 | guest_memory_layout::EXEC_GENERATION,
                            Ordering::Release,
                        );
                    if DIAGNOSTIC {
                        RAM[1].write(fork_vm_report(fork_vm) + 4, &image_kind.to_le_bytes());
                    }
                    FORK_VMS[fork_vm].image.store(image_kind, Ordering::Relaxed);
                    FORK_VMS[fork_vm].exec_pid.store(ids as u32, Ordering::Release);
                    return Some(true);
                }
                cpu.regs.gpr[0] = (-2i64) as u64;
                Some(true)
            });
        }
    }
    Some(false)
}
