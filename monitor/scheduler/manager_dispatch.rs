// SPDX-License-Identifier: GPL-2.0-only
//! Resource manager requests, container lifetime and hardware assignment.
use super::{
    ASSIGN_DEVICE, ASSIGN_MEMORY, ATTACH_PROCESS_VM, ATTACH_SERVICE_VM, BELLS, BIND_REPLY,
    CANCEL_MEMORY, CAPS, CHECK_TABLES, COMPANION_PROCESS, COMPONENTS, CONTAINER_EXEC_STATUS,
    CONTAINER_OWNER, CONTAINER_TOKEN, CORES, CPUID_EXIT, CREATE_CONTAINER, CapabilityRight,
    CapabilityTable, ComponentKind, ContainerGrants, ContainerId, DEVICE_HANDLE, DIAGNOSTIC, EPTS,
    EXEC_CONTAINER, handoff, EXEC_RUNNING, EXTRA_VMS, EndpointIndex, ExtendedPageTable,
    FIND_CONTROL, FIND_DEVICE, FIND_NAMESPACE, FIND_RPC_ENDPOINT, FREE_MEMORY_BANK, ForkState,
    GRANT, GRANT_PAGE_COUNT, GuestRam, LINUX_ID, MANAGER_EXEC_STATUS, MANAGER_HANDLES,
    MANAGER_VCPU, MEMORY_BASE, MemoryBankReservation, MonitorLock, NAMESPACE_BASE, NicAssignment,
    ORIGINAL_VMS, Ordering, PAGE_BASE, PEER_ENDPOINTS, PEER_RPC_ENDPOINT_HANDLE, QUEUE_BASES, RAM,
    REMAINING_COUNT, REVOKE, RPC_ENDPOINT_BASE, RuntimeRequest, SET_QUANTUM, STOP_CONTAINER,
    THREADS, TIMER_EXIT, UNBIND_REPLY, UPSTREAM_PROCESS, VCPUS, VCPU_SCHEDULES, VM_COUNT,
    VM_SCHEDULES, VmId, WAIT, WAIT_HANDLE, affinity, capabilities, change_grant, cpu_storage,
    exec_arguments, exit_dispatch, guest_memory, guest_memory_layout, init_vcpu, initialize_image,
    pci_configuration, same_container, serial_progress_log, start_application_processors,
    thread_group, vcpu_lifecycle, vmx,
};

pub(super) struct ResourceManagerState {
    vmcs_assignments: vcpu_lifecycle::VmcsAssignments<VCPUS>,
    containers: capabilities::ContainerTable<VM_COUNT>,
    exec_request: exec_arguments::ExecArguments,
    exec_receipt: vcpu_lifecycle::ExecReceipt,
    banks: [Option<MemoryBankReservation>; COMPONENTS.len()],
    dma_size: usize,
    created: [bool; VCPUS],
    cpu: vmx::VirtualCpu,
    ept: ExtendedPageTable,
    authority: CapabilityTable<{ MANAGER_HANDLES }>,
}
pub(super) static MANAGER: MonitorLock<ResourceManagerState> = MonitorLock::new(ResourceManagerState {
    vmcs_assignments: vcpu_lifecycle::VmcsAssignments::new(),
    containers: capabilities::ContainerTable::new(),
    exec_request: exec_arguments::ExecArguments::new(),
    exec_receipt: vcpu_lifecycle::ExecReceipt::new(),
    banks: [None; COMPONENTS.len()],
    dma_size: 0,
    created: [false; VCPUS],
    cpu: vmx::VirtualCpu::new(),
    ept: ExtendedPageTable::new(),
    authority: CapabilityTable::new(),
});
static MANAGER_RAM: GuestRam = GuestRam::new();
impl ResourceManagerState {
    pub(super) fn configure(&mut self, hw: &vmx::VmxHardware, capacities: [usize; ORIGINAL_VMS]) -> Option<()> {
        self.authority.install(WAIT_HANDLE as usize, CapabilityRight::Wait)?;
        let all_cores = u32::MAX >> (32 - CORES);
        for (vm, vcpus) in capacities.into_iter().enumerate() {
            let cores = if COMPONENTS[vm] == ComponentKind::NicDriver {
                self.authority
                    .install(DEVICE_HANDLE, CapabilityRight::DeviceGrant { vm: VmId(vm) })?;
                1
            } else {
                all_cores
            };
            for index in 0..GRANT_PAGE_COUNT {
                self.authority.install(
                    PAGE_BASE as usize + vm * GRANT_PAGE_COUNT + index,
                    CapabilityRight::Page { vm: VmId(vm), index },
                )?;
            }
            self.authority
                .install(NAMESPACE_BASE + vm, CapabilityRight::Namespace(VmId(vm)))?;
            self.authority
                .install(vm, CapabilityRight::Schedule { vm: VmId(vm), vcpus, cores })?;
        }
        for fork_vm in 0..guest_memory_layout::FORK_VM_COUNT {
            let vm = ORIGINAL_VMS + fork_vm;
            let handle = guest_memory_layout::FORK_VM_SCHEDULE + fork_vm;
            self.authority.install(
                handle,
                CapabilityRight::Schedule {
                    vm: VmId(vm),
                    vcpus: guest_memory_layout::FORK_VM_VCPU_COUNT,
                    cores: all_cores,
                },
            )?;
            self.authority.install(
                handle + guest_memory_layout::FORK_VM_COUNT,
                CapabilityRight::Namespace(VmId(vm)),
            )?;
        }
        for n in 0..EXTRA_VMS {
            let vm = UPSTREAM_PROCESS + n;
            let handle = guest_memory_layout::ADDITIONAL_SCHEDULE + n;
            self.authority.install(
                handle,
                CapabilityRight::Schedule {
                    vm: VmId(vm),
                    vcpus: 1,
                    cores: all_cores,
                },
            )?;
            self.authority
                .install(handle + EXTRA_VMS, CapabilityRight::Namespace(VmId(vm)))?;
        }
        if guest_memory_layout::COMPANION_SERVICE {
            let client = if guest_memory_layout::PAIR_COPY {
                UPSTREAM_PROCESS
            } else {
                COMPANION_PROCESS
            };
            self.authority
                .install(MANAGER_HANDLES - 1, CapabilityRight::Signal(VmId(client)))?;
        }
        for endpoint_offset in 0..guest_memory_layout::ADDITIONAL_ENDPOINTS {
            self.authority.install(
                PEER_RPC_ENDPOINT_HANDLE + PEER_ENDPOINTS + endpoint_offset,
                CapabilityRight::RpcEndpoint(EndpointIndex(guest_memory_layout::UPSTREAM_RPC_ENDPOINT_BASE + endpoint_offset)),
            )?;
        }
        for memory_bank_index in 0..guest_memory::MEMORY_BANKS {
            self.authority
                .install(MEMORY_BASE + memory_bank_index, CapabilityRight::MemoryBank(memory_bank_index))?;
        }
        for endpoint_index in 0..guest_memory_layout::APPLICATION_ENDPOINTS {
            self.authority
                .install(RPC_ENDPOINT_BASE + endpoint_index, CapabilityRight::RpcEndpoint(EndpointIndex(endpoint_index)))?;
        }
        for endpoint_offset in 0..PEER_ENDPOINTS {
            self.authority.install(
                PEER_RPC_ENDPOINT_HANDLE + endpoint_offset,
                CapabilityRight::RpcEndpoint(EndpointIndex(guest_memory_layout::SOCKET_ENDPOINTS + endpoint_offset)),
            )?;
        }
        for id in 0..ORIGINAL_VMS {
            const RETIRE_BASE: usize = 40;
            const SIGNAL_BASE: usize = 11;
            self.authority
                .install(RETIRE_BASE + id, CapabilityRight::Retire(VmId(id)))?;
            self.authority
                .install(SIGNAL_BASE + id, CapabilityRight::Signal(VmId(id)))?;
        }
        self.ept.init(
            &MANAGER_RAM,
            ComponentKind::ResourceManager,
            include_bytes!(concat!(env!("GUEST_DIR"), "/manager.elf")),
        )?;
        if CHECK_TABLES {
            self.ept.check_isolation(&MANAGER_RAM, ComponentKind::ResourceManager);
        }
        self.cpu.init(
            hw,
            self.ept.pointer(),
            None,
            vmx::VmEntry::User(MANAGER_RAM.start(ComponentKind::ResourceManager)),
            64000,
        )
    }
    fn reply_binding(&mut self, op: u32, value: u32) -> Option<u32> {
        if op == UNBIND_REPLY {
            vcpu_lifecycle::unbind_reply(&mut self.authority, value, |right| {
                CAPS.iter()
                    .any(|caps| caps.wait(|space| space.contains(right)))
            })?;
            return Some(0);
        }
        {
            let CapabilityRight::Schedule { vm: VmId(vm), .. } = self.authority.get(u64::from(op & 255))? else {
                return None;
            };
            let CapabilityRight::RpcEndpoint(EndpointIndex(endpoint_index)) = self.authority.get(u64::from(value >> 8))? else {
                return None;
            };
            let local_endpoint = RAM[vm].rpc_endpoints().local_reply_index(endpoint_index)?;
            if !COMPONENTS[vm].accepts_reply(local_endpoint, (value & 255) as usize, &COMPONENTS) {
                return None;
            }
        }
        vcpu_lifecycle::bind_reply(
            &mut self.authority,
            op & 255,
            value,
            &QUEUE_BASES,
            &self.created,
        )?;
        Some(0)
    }
    fn transfer(&self, op: u32, operand: u32) -> Option<u32> {
        let t = capabilities::CapabilityTransfer::resolve(&self.authority, u64::from(op & 255), operand)?;
        let vm = t.vm.0;
        let caps = CAPS.get(vm)?;
        if op & !255 == REVOKE {
            let _closed = t
                .is_page()
                .then(|| VM_SCHEDULES[vm].translations.stop(start_application_processors::kick));
            caps.wait(|space| {
                t.revoke(space, |index| {
                    EPTS[vm].wait(|ept| ept.set_grant(&RAM[vm], index, None))
                })
            })?;
        } else {
            if CONTAINER_OWNER[vm].owner()
                .is_some_and(|owner| self.containers.sealed(owner))
            {
                return None;
            }
            caps.wait(|space| t.grant(space))?;
        }
        Some(0)
    }
    // The manager stays on the boot core. Its VMCS remains active on that
    // core and run() selects it again after other vCPUs have used the CPU.
    fn create_container(&mut self, packet: u32) -> Option<ContainerId> {
        let (namespace, grants) = ContainerGrants::decode_launch(packet)?;
        let CapabilityRight::Namespace(owner @ VmId(vm)) = self.authority.get(namespace.into())? else {
            return None;
        };
        if !COMPONENTS[vm].uses_linux_shim() || self.created[QUEUE_BASES[vm]]
            || CONTAINER_OWNER[vm].owner().is_some() {
            return None;
        }
        self.containers.create_with_grants(owner, &CONTAINER_OWNER[vm], grants)
    }

    fn attach_container_vm(&self, op: u32, namespace: u32) -> Option<()> {
        let (owner, grants) = self.containers.lookup(ContainerId::from_leaf(op)?)?;
        let CapabilityRight::Namespace(VmId(vm)) = self.authority.get(namespace.into())? else {
            return None;
        };
        let component = COMPONENTS[vm];
        let allowed = if op & !CONTAINER_TOKEN == ATTACH_SERVICE_VM {
            guest_memory_layout::PRIVATE_ETHERNET && component == ComponentKind::Service
                && core::ptr::eq(RAM[vm].rpc_endpoints(), RAM[owner.0].rpc_endpoints())
        } else {
            component.uses_linux_shim() && RAM[vm].same_container_resources(&RAM[owner.0])
                && (component.fork_vm_index().is_none() || grants.attach_fork_vm)
        };
        if !allowed { return None; }
        CONTAINER_OWNER[vm].claim(owner, self.containers.sealed(owner), self.created[QUEUE_BASES[vm]])
    }

    fn reclaim_container(&mut self, owner: usize) -> Option<()> {
        for (vm, caps) in CAPS.iter().enumerate() {
            if !same_container(vm, owner) { continue; }
            let _closed =
                VM_SCHEDULES[vm].translations.stop(start_application_processors::kick);
            caps.wait(|space| *space = CapabilityTable::new());
            VM_SCHEDULES[vm].exec_generation.store(0, Ordering::Relaxed);
            VM_SCHEDULES[vm].executable.store(usize::MAX, Ordering::Relaxed);
            if !self.created[QUEUE_BASES[vm]] {
                continue;
            }
            if COMPONENTS[vm].uses_linux_shim() {
                thread_group(vm).wait(|group| group.retire_group());
            }
            let memory_bank_index = self.banks[vm].map(|lease| lease.memory_bank_index);
            EPTS[vm].wait(|ept| ept.reclaim(&RAM[vm], memory_bank_index))?;
            for id in QUEUE_BASES[vm]..QUEUE_BASES[vm + 1] {
                if !self.created[id] {
                    continue;
                }
                VCPU_SCHEDULES[id].futex.clear();
                cpu_storage(id)?.wait(|cpu| *cpu = vmx::VirtualCpu::new());
                VCPU_SCHEDULES[id].vmcs_index.store(VCPUS, Ordering::Release);
                self.vmcs_assignments.release(id)?;
            }
        }
        super::HANDOFFS[owner].reclaim();
        self.containers.finish_stop(
            VmId(owner),
            &CONTAINER_OWNER,
            &mut self.banks,
            &mut self.authority,
            |VmId(vm)| self.created[QUEUE_BASES[vm]],
        )?;
        Some(())
    }

    fn stop_container(&mut self, op: u32) -> Option<u32> {
        let Some(id) = ContainerId::from_leaf(op) else { return Some(u32::MAX) };
        let Some(VmId(owner)) = self.containers.stop(id, |VmId(vm)| {
            MANAGER_EXEC_STATUS.load(Ordering::Acquire) == EXEC_RUNNING
                && super::reserved_process(vm, super::ProcessGrants::EXEC_GROUP).is_some()
        }) else { return Some(u32::MAX) };
        let mut live = 0;
        for (vm, count) in VM_SCHEDULES.iter().map(|vm| &vm.remaining).enumerate() {
            if !same_container(vm, owner) {
                continue;
            }
            for admission in VCPU_SCHEDULES[QUEUE_BASES[vm]..QUEUE_BASES[vm + 1]].iter().map(|vcpu| &vcpu.admission) {
                admission.request_retirement();
            }
            live += count.load(Ordering::Acquire);
        }
        if live == 0 {
            self.reclaim_container(owner)?;
            serial_progress_log::record(b"reclaimed", owner, id.token());
        }
        BELLS.tick();
        Some(live)
    }

    fn exec_container(&mut self, op: u32, value: u32) -> Option<u32> {
        let owner = ContainerId::from_leaf(op)
            .and_then(|id| self.containers.lookup(id))
            .and_then(|(owner, grants)| grants.managed_exec.then_some(owner))?;
        let VmId(exec) = super::reserved_process(owner.0, super::ProcessGrants::EXEC_GROUP)?;
        if !self.exec_receipt.available()
            || MANAGER_EXEC_STATUS.load(Ordering::Acquire) == EXEC_RUNNING
            || !guest_memory_layout::EXEC_CHILD
            || !self.created[exec]
            || handoff(exec).lease.started()
            || !handoff(exec).lease.claim(ForkState::ExecutingManagedProcess)
        {
            return None;
        }
        let result = (|| {
            let args = &mut self.exec_request;
            args.capture_launch(
                &MANAGER_RAM,
                value as usize,
                guest_memory::workload::EXEC_PROGRAM_PATH.as_bytes(),
            )?;
            let pid = thread_group::allocate_process_id().ok_or(11)?;
            args.install(&RAM[exec], (1 << 32) | u64::from(pid))
                .map(|()| pid)
        })();
        let Ok(pid) = result else {
            handoff(exec).lease.cancel();
            return None;
        };
        self.exec_receipt.started(pid);
        MANAGER_EXEC_STATUS.store(EXEC_RUNNING, Ordering::Relaxed);
        handoff(exec).lease.start();
        BELLS.tick();
        Some(pid)
    }

    pub(super) fn step(&mut self, hw: &vmx::VmxHardware, changed: bool, nic: &mut NicAssignment) -> Option<()> {
        match self.cpu.run(hw, changed)? {
            (TIMER_EXIT, true) => return Some(()),
            (CPUID_EXIT, true) => (),
            (reason, true) if exit_dispatch::interrupt(reason)? => return Some(()),
            _ => return None,
        }
        let op = self.cpu.regs.gpr[0] as u32;
        let value = self.cpu.regs.gpr[2] as u32;
        let (result, secondary_result) = match RuntimeRequest::decode(&self.authority, op, value) {
            Some(request) => self.runtime_call(hw, request)?,
            None => self.capability_call(nic, op, value)?,
        };
        if DIAGNOSTIC && result != u32::MAX {
            let offset = match op & !255 {
                WAIT => Some(5),
                REMAINING_COUNT => Some(6),
                SET_QUANTUM => Some(7),
                _ => None,
            };
            if let Some(offset) = offset {
                RAM[1].write(
                    guest_memory_layout::TEST_REPORT + guest_memory_layout::REPORT_VCPUS + offset,
                    &[1],
                );
            }
        }
        self.cpu.regs.gpr[..4].copy_from_slice(&[
            u64::from(result),
            u64::from(secondary_result),
            0,
            0,
        ]);
        vmx::advance()
    }

    fn runtime_call(&mut self, hw: &vmx::VmxHardware, request: RuntimeRequest) -> Option<(u32, u32)> {
        let mut secondary_result = 0;
        let result = match request {
            RuntimeRequest::Wait => {
                BELLS.wait(MANAGER_VCPU);
                0
            }
            RuntimeRequest::Page { vm: VmId(vm), .. } if !self.created[QUEUE_BASES[vm]] => u32::MAX,
            RuntimeRequest::Page {
                vm: VmId(vm),
                index,
                writable,
            } => change_grant(vm, index, writable).map_or(u32::MAX, |()| 0),
            RuntimeRequest::Create { target, argument, parked } => self.create_vcpu(hw, target, argument, parked)?,
            RuntimeRequest::Activate { target, enabled } => self.activate_vcpu(target, enabled)?,
            RuntimeRequest::ExitStatus(VmId(vm)) => VM_SCHEDULES[vm].exit_code.load(Ordering::Acquire),
            RuntimeRequest::Count(VmId(vm)) => VM_SCHEDULES.get(vm)?.remaining.load(Ordering::Acquire),
            RuntimeRequest::HeapPages { vm: VmId(vm), pages } => match (
                self.banks[vm].as_mut(),
                guest_memory::HeapBudget::pages(pages),
            ) {
                (Some(reservation), Some(budget)) if !self.created[QUEUE_BASES[vm]] => {
                    reservation.heap = budget;
                    0
                }
                _ => u32::MAX,
            },
            RuntimeRequest::Capacity { vcpus, cores } => {
                secondary_result = cores;
                u32::try_from(vcpus).ok()?
            }
            // Once a VMCS is attached to a core, changing its affinity requires
            // an explicit detach on that core. Placement is fixed at creation.
            RuntimeRequest::Placement { vm: VmId(vm), mask } if !self.created[QUEUE_BASES[vm]] => {
                VM_SCHEDULES[vm].placement.store(mask, Ordering::Release);
                0
            }
            RuntimeRequest::Placement { .. } => u32::MAX,
            RuntimeRequest::Quantum { vm: VmId(vm), ticks } => {
                VM_SCHEDULES.get(vm)?.quantum.store(ticks, Ordering::Release);
                0
            }
        };
        Some((result, secondary_result))
    }

    fn create_vcpu(&mut self, hw: &vmx::VmxHardware, target: vcpu_lifecycle::VcpuTarget, argument: u16, parked: bool) -> Option<u32> {
        let VmId(vm) = target.vm();
        let id = target.resolve(&QUEUE_BASES)?.0;
        let is_leader = target.is_leader();
        let eligible = if is_leader {
            (!COMPONENTS[vm].uses_linux_shim()
                || (self.banks[vm].is_some()
                    && CONTAINER_OWNER[vm].owner().is_some()))
                && affinity(id) != 0
                && VM_SCHEDULES[vm].quantum.load(Ordering::Relaxed) != 0
        } else {
            self.created[QUEUE_BASES[vm]]
        };
        let service_unowned = guest_memory_layout::PRIVATE_ETHERNET
            && COMPONENTS[vm] == ComponentKind::Service
            && CONTAINER_OWNER[vm].owner().is_none();
        let stopped = CONTAINER_OWNER[vm].owner()
            .is_some_and(|owner| self.containers.sealed(owner));
        if stopped || service_unowned || !eligible || *self.created.get(id)? {
            return Some(u32::MAX);
        }
        let _closed = VM_SCHEDULES[vm].translations.stop(start_application_processors::kick);
        let pointer = if is_leader {
            if let Some(reservation) = self.banks[vm] {
                RAM[vm].assign_bank(reservation.memory_bank_index)?;
                RAM[vm].set_heap_budget(reservation.heap);
            }
            let (size, pointer) = initialize_image(vm, u64::from(argument), false)?;
            if COMPONENTS[vm] == ComponentKind::NicDriver {
                self.dma_size = size;
            }
            if vm == LINUX_ID {
                THREADS.wait(|threads| threads.limit_before_start(1))?;
            }
            pointer
        } else {
            EPTS[vm].wait(|ept| ept.pointer())
        };
        VCPU_SCHEDULES[id].vmcs_index.store(self.vmcs_assignments.allocate(id)?, Ordering::Release);
        init_vcpu(hw, vm, id, pointer, VM_SCHEDULES[vm].quantum.load(Ordering::Relaxed))?;
        self.cpu.select()?; // VMCS initialization selected the new vCPU.
        if parked {
            BELLS.wait(id);
        }
        VCPU_SCHEDULES[id].admission
            .provision(false, is_leader && COMPONENTS[vm].fork_vm_index().is_none())?;
        self.created[id] = true;
        if is_leader {
            serial_progress_log::record(b"created", vm, id as u32);
        }
        let count = VM_SCHEDULES[vm].remaining.fetch_add(1, Ordering::AcqRel) + 1;
        if DIAGNOSTIC && vm < ORIGINAL_VMS {
            RAM[1].write(
                guest_memory_layout::TEST_REPORT
                    + guest_memory_layout::REPORT_VCPUS
                    + vm,
                &[count as u8],
            );
        }
        Some(0)
    }

    fn activate_vcpu(&mut self, target: vcpu_lifecycle::VcpuTarget, enabled: bool) -> Option<u32> {
        let VmId(vm) = target.vm();
        let id = target.resolve(&QUEUE_BASES)?.0;
        if vm == 2 && target.is_leader() && enabled {
            serial_progress_log::record(b"resume", vm, 0);
        }
        let _closed = VM_SCHEDULES.get(vm)?.translations
            .stop(start_application_processors::kick);
        let changed = VCPU_SCHEDULES.get(id)?.admission
            .activate(enabled);
        Some(if changed.is_none() {
            u32::MAX
        } else if enabled
            && vm == LINUX_ID
            && THREADS.wait(|group| group.admit_thread(target.local_index())).is_none()
        {
            VCPU_SCHEDULES[id].admission.activate(false)?;
            u32::MAX
        } else {
            BELLS.tick();
            0
        })
    }

    fn capability_call(&mut self, nic: &mut NicAssignment, op: u32, value: u32) -> Option<(u32, u32)> {
        let mut secondary_result = 0;
        let result = match op {
            _ if op & !255 == FIND_CONTROL && value == 0 => {
                let (signal, retire) = self.authority.control_handles(u64::from(op & 255));
                secondary_result = retire;
                signal
            }
            _ if op & !255 == FIND_NAMESPACE && value == 0 => self
                .authority
                .namespace_for_schedule(u64::from(op & 255))
                .unwrap_or(u32::MAX),
            _ if op == FIND_RPC_ENDPOINT => {
                let (handle, reply) = self.authority.endpoint_handles(EndpointIndex(value as usize));
                secondary_result = reply;
                handle
            }
            _ if op == CREATE_CONTAINER => self.create_container(value).map_or(u32::MAX, ContainerId::token),
            _ if matches!(op & !CONTAINER_TOKEN, ATTACH_SERVICE_VM | ATTACH_PROCESS_VM) => {
                self.attach_container_vm(op, value).map_or(u32::MAX, |_| 0)
            }
            _ if op & !CONTAINER_TOKEN == STOP_CONTAINER
                && value == 0
                && guest_memory_layout::PRIVATE_ETHERNET =>
            {
                self.stop_container(op)?
            }
            _ if op & !CONTAINER_TOKEN == EXEC_CONTAINER => {
                self.exec_container(op, value).map_or(u32::MAX, |pid| {
                    secondary_result = pid;
                    0
                })
            }
            _ if op & !CONTAINER_TOKEN == CONTAINER_EXEC_STATUS => {
                match ContainerId::from_leaf(op).and_then(|id| self.containers.active(id)) {
                    Some(owner) if CONTAINER_OWNER[0].owner() == Some(owner) => self
                        .exec_receipt
                        .status(value, MANAGER_EXEC_STATUS.load(Ordering::Acquire))
                        .unwrap_or(u32::MAX),
                    _ => u32::MAX,
                }
            }
            _ if op == FREE_MEMORY_BANK && value == 0 => {
                self.authority.free_bank().unwrap_or(u32::MAX)
            }
            _ if matches!(op & !255, ASSIGN_MEMORY | CANCEL_MEMORY) => {
                match self.authority.get(u64::from(op & 255)) {
                    Some(CapabilityRight::Namespace(VmId(vm)))
                        if COMPONENTS[vm].uses_linux_shim() && !self.created[QUEUE_BASES[vm]] =>
                    {
                        let reservation = &mut self.banks[vm];
                        if op & !255 == ASSIGN_MEMORY {
                            MemoryBankReservation::reserve(
                                reservation,
                                &mut self.authority,
                                value as usize,
                            )
                        } else {
                            MemoryBankReservation::cancel(
                                reservation,
                                &mut self.authority,
                                value as usize,
                            )
                        }
                        .map_or(u32::MAX, |()| 0)
                    }
                    _ => u32::MAX,
                }
            }
            _ if op & !255 == FIND_DEVICE && value == 0 => self
                .authority
                .device_grant(u64::from(op & 255))
                .unwrap_or(u32::MAX),
            _ if op & !255 == ASSIGN_DEVICE => self.assign_device(nic, op, value),
            _ if op & !255 == BIND_REPLY || op == UNBIND_REPLY => {
                self.reply_binding(op, value).unwrap_or(u32::MAX)
            }
            _ if matches!(op & !255, GRANT | REVOKE) => {
                self.transfer(op, value).unwrap_or(u32::MAX)
            }
            _ => u32::MAX,
        };
        Some((result, secondary_result))
    }

    fn assign_device(&mut self, nic: &mut NicAssignment, op: u32, value: u32) -> u32 {
        let ns = u64::from(op & 255);
        match self.authority.get(ns) {
            Some(CapabilityRight::Namespace(VmId(vm)))
                if COMPONENTS[vm] == ComponentKind::NicDriver && VM_SCHEDULES[vm].remaining.load(Ordering::Relaxed) != 0 =>
            {
                CAPS[vm]
                    .wait(|dest| {
                        let mut issuer = self.authority;
                        let mut target = *dest;
                        capabilities::assign_device(
                            &mut issuer,
                            ns,
                            value as usize,
                            VmId(vm),
                            &mut target,
                        )?;
                        nic.prepare(&RAM[vm], self.dma_size)?;
                        self.authority = issuer;
                        *dest = target;
                        pci_configuration::command(pci_configuration::DeviceAccess::Dma);
                        Some(())
                    })
                    .map_or(u32::MAX, |()| 0)
            }
            _ => u32::MAX,
        }
    }
}
