// SPDX-License-Identifier: GPL-2.0-only
//! CPU startup, scheduling loop and vCPU selection.
use super::{
    BELLS, DOMAIN_KINDS, DomainKind, DIAGNOSTIC, EXIT_PAGES, I350Device, IDLE_RETURNS, LAUNCH,
    MANAGER, MANAGER_BANK, MANAGER_VCPU, MemoryMap, NicAssignment, Ordering, PROFILE, PageTable,
    QUEUE_BASES, QUEUES, RAM, CPU_RUN_QUEUE, VCPUS, VCPU_SCHEDULES, VM_SCHEDULES, affinity,
    apply_exec_generation, cpu_storage, cpu_tables_and_registers, deliver_fork_signal,
    finish_exec_group, guest_memory, guest_memory_layout, pci_configuration, restart_application,
    run_cpu_assignment, cpu_run_queue, serial_progress_log, service_timers, start_application_processors,
    thread_group, tsc_ticks, vm_index, vmcs_fields, vmx,
};

struct MonitorCpu {
    vmxon: PageTable,
    tss: vmx::HostTss,
}
// Any CPU can run the deepest syscall and thread-group paths. The BSP
// also keeps Monitor alive while reusing the retired EFI map as its stack.
// Budget for thread-group temporaries as the image's thread limit grows.
pub(crate) const CPU_STACK_BYTES: usize = (2 * core::mem::size_of::<MonitorCpu>()
    + 2 * core::mem::size_of::<thread_group::ThreadGroup>()
    + 128 * 1024)
    .next_power_of_two();
const _: () = assert!(CPU_STACK_BYTES <= core::mem::size_of::<MemoryMap>());
pub(crate) fn run() -> ! {
    let mut monitor = MonitorCpu {
        vmxon: PageTable::empty(),
        tss: vmx::HostTss::new(),
    };
    serial_progress_log::record(b"start", 0, 0);
    monitor.start();
    serial_progress_log::record(b"stopped", 0, 0);
    pci_configuration::command(pci_configuration::DeviceAccess::Disabled);
    // Hardware can still hold addresses into this frame after a failed start.
    cpu_tables_and_registers::halt(&monitor)
}
impl MonitorCpu {
    fn start(&mut self) -> Option<()> {
        if PROFILE {
            for (id, page) in EXIT_PAGES.iter().enumerate() {
                page.bind(vm_index(id));
            }
            serial_progress_log::record(
                b"syscall-pages-v3",
                EXIT_PAGES.as_ptr() as usize,
                VCPUS as u32,
            );
        }
        pci_configuration::command(pci_configuration::DeviceAccess::Disabled);
        let bar = if guest_memory_layout::PRIVATE_ETHERNET && !pci_configuration::nic_present() {
            None
        } else {
            pci_configuration::isolate_port()?;
            Some(pci_configuration::aperture()?)
        };
        let hw = vmx::VmxHardware::enable(
            &mut self.vmxon,
            &mut self.tss,
            &cpu_tables_and_registers::GDT,
        )?;
        // These images still reserve disjoint legacy socket endpoint bank. Limit
        // the initial CPU grants to the backing each image actually owns.
        let limit = guest_memory_layout::application_endpoint_capacity(&DOMAIN_KINDS);
        MANAGER.wait(|manager| manager.configure(&hw, [1, 1, 1, 1, limit]))?;
        static STACKS: start_application_processors::ProcessorStacks<CPU_STACK_BYTES> =
            start_application_processors::ProcessorStacks::new();
        STACKS.launch_all()?;
        serial_progress_log::record(b"cpus", 0, start_application_processors::cpu_mask().count_ones());
        serve_cpu(0, &hw, NicAssignment { bar, device: None })
    }
}

pub(crate) fn ap(index: usize) -> ! {
    let gdt = &cpu_tables_and_registers::AP_GDTS[index - 1];
    cpu_tables_and_registers::load_gdt(gdt);
    let mut vmxon = PageTable::empty();
    let mut tss = vmx::HostTss::new();
    if let Some(hw) = vmx::VmxHardware::enable(&mut vmxon, &mut tss, gdt) {
        start_application_processors::ready(index);
        let _ = serve_cpu(index, &hw, NicAssignment::default());
    }
    cpu_tables_and_registers::halt(&(&vmxon, &tss))
}

fn run_cpu(
    hw: &vmx::VmxHardware,
    cpu_index: usize,
    mut nic: NicAssignment,
    mut run: impl FnMut(usize, &mut Option<usize>, Option<&mut I350Device>) -> Option<bool>,
) -> Option<()> {
    let mut cursor = 0;
    let mut previous = None;
    let sleeper = (cpu_index != 0)
        .then(cpu_tables_and_registers::MonitorSupported::detect)
        .flatten();
    let mut last_tick = 0;
    loop {
        let before = BELLS.generation.load(Ordering::Acquire);
        if cpu_index == 0 {
            if let Some((seconds, nanos)) = tsc_ticks::clock(1) {
                let ms = seconds * 1000 + nanos / 1_000_000;
                if ms != last_tick {
                    last_tick = ms;
                    service_timers(ms);
                }
            }
        }
        let placed = |vm: usize| {
            if vm == MANAGER_BANK {
                return cpu_index == 0;
            }
            VM_SCHEDULES[vm].placement.load(Ordering::Acquire) & (1 << cpu_index) != 0
        };
        let runnable = |vm: usize, id: usize| {
            if vm == MANAGER_BANK {
                if BELLS.is_sleeping(id) && super::manager_dispatch::control_pending() {
                    BELLS.ring(id);
                }
                return !BELLS.is_sleeping(id);
            }
            if cpu_index == 0 && BELLS.is_sleeping(id) {
                super::poll_socket_reply(id);
            }
            let Some(cpu) = VCPU_SCHEDULES.get(id) else { return false };
            cpu.admission.retiring() || (cpu.admission.runnable()
                && !BELLS.is_sleeping(id)
                && !RAM[vm].rpc_endpoints().poll_wait(DOMAIN_KINDS[vm]).is_some_and(|wait| wait.is_parked()))
        };
        let ready = cpu_run_queue::eligible(&QUEUES.bases, QUEUES.masks,
            |word| QUEUES.owners.get(word).copied().is_some_and(placed),
            |word, id| QUEUES.owners.get(word).is_some_and(|&vm| runnable(vm, id)));
        if let Some(turn) = CPU_RUN_QUEUE.claim(ready, cursor) {
            let banked = turn.id();
            cursor = banked + 1;
            let word = banked / usize::BITS as usize;
            let vm = *QUEUES.owners.get(word)?;
            let id = QUEUES.bases.get(word)?.checked_add(banked % usize::BITS as usize)?;
            let Some(turn) = turn.recheck(|_| placed(vm) && runnable(vm, id)) else {
                continue;
            };
            if vm == MANAGER_BANK {
                if MANAGER
                    .wait(|manager| manager.step(hw, previous != Some(MANAGER_BANK), &mut nic))
                    .is_some()
                {
                    turn.yield_now();
                } else if LAUNCH.monitor_serial {
                    if vmx::read(vmcs_fields::EXIT_REASON) == Some(48) {
                        serial_progress_log::record(
                            b"manager-ept",
                            vmx::read(vmcs_fields::GUEST_PHYSICAL_ADDRESS).unwrap_or(u64::MAX) as usize,
                            vmx::read(vmcs_fields::GUEST_RSP).unwrap_or(u64::MAX) as u32,
                        );
                    }
                    serial_progress_log::record(
                        b"manager-stopped",
                        MANAGER_BANK,
                        vmx::read(vmcs_fields::EXIT_REASON).unwrap_or(u64::MAX) as u32,
                    );
                }
                previous = Some(MANAGER_BANK);
                continue;
            }
            match run(id, &mut previous, nic.device.as_mut()) {
                Some(true) => turn.yield_now(),
                retired => {
                    serial_progress_log::record(b"retired", vm, u32::from(retired.is_none()));
                    // The last queue claimant is the only possible hardware
                    // owner. A failed clear must never publish completion.
                    if guest_memory_layout::PRIVATE_ETHERNET {
                        cpu_storage(id)?.wait(|cpu| cpu.detach())?;
                    }
                    VCPU_SCHEDULES.get(id)?.admission.retire();
                    let role = *DOMAIN_KINDS.get(vm)?;
                    let endpoints = RAM.get(vm)?.rpc_endpoints();
                    if role == DomainKind::Service {
                        endpoints.close_ethernet();
                    }
                    if let Some(endpoint) = role.stream_writer_endpoint() {
                        // The vCPU owns the stream writer. Dropping
                        // its final queue claim must publish EOF on every path.
                        endpoints
                            .socket_endpoint(endpoint)?
                            .own
                            .writer_closed
                            .store(1, Ordering::Release);
                    }
                    // Vacant admission rejects stale scans in turn.recheck.
                    // Return the claim before the manager sees the last exit.
                    previous = None;
                    turn.yield_now();
                    VM_SCHEDULES.get(vm)?.remaining.fetch_sub(1, Ordering::AcqRel);
                    BELLS.ring(MANAGER_VCPU);
                    if retired.is_none() {
                        if role == DomainKind::NicDriver {
                            pci_configuration::command(pci_configuration::DeviceAccess::Disabled);
                        }
                    }
                }
            }
        } else if let Some(sleeper) = &sleeper {
            if sleeper.wait_for_store(&BELLS.generation, before) && DIAGNOSTIC {
                IDLE_RETURNS.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            core::hint::spin_loop();
        }
    }
}
fn serve_cpu(cpu_index: usize, hw: &vmx::VmxHardware, nic: NicAssignment) -> Option<()> {
    // One generation per EPT on this logical processor. The cache stays
    // on the CPU when a pooled VMCS moves to another processor.
    let mut ept_seen = [guest_memory::EptGeneration::UNSEEN; DOMAIN_KINDS.len()];
    run_cpu(hw, cpu_index, nic, |id, previous, device| {
        cpu_storage(id)?.with(|cpu| {
            // A queue claim grants execution time. The storage lock independently
            // protects the VMCS and its registers from concurrent mutable access.
            if VCPU_SCHEDULES[id].admission.retiring() {
                cpu.alive = false;
                return None;
            }
            if !cpu.alive {
                return Some(false);
            }
            let cpu_assignment = id - QUEUE_BASES[vm_index(id)];
            if deliver_fork_signal(cpu, id, cpu_assignment)? {
                return Some(true);
            }
            let migrates = affinity(id).count_ones() > 1;
            cpu.set_quantum(VM_SCHEDULES[vm_index(id)].quantum.load(Ordering::Acquire));
            let result = run_cpu_assignment(hw, cpu, id, cpu_assignment, device, previous, cpu_index, &mut ept_seen);
            apply_exec_generation(hw, cpu, id, result, cpu_assignment)?;
            finish_exec_group(hw, cpu, id, result)?;
            restart_application(hw, cpu, id, result)?;
            if migrates {
                cpu.detach()?;
            }
            result?;
            Some(cpu.alive)
        })?
    })
}
