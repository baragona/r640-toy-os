// SPDX-License-Identifier: GPL-2.0-only
//! Resource manager requests, container lifetime and hardware assignment.
use super::{
    ASSIGN_DEVICE, ASSIGN_MEMORY, ATTACH_PROCESS_VM, ATTACH_SERVICE_VM, BELLS, BIND_REPLY,
    CANCEL_MEMORY, RIGHT_TABLES, CHECK_TABLES, COMPANION_PROCESS, DOMAIN_KINDS, CONTAINER_EXEC_STATUS,
    CONTAINER_OWNER, CONTAINER_TOKEN, CPUID_EXIT, CREATE_CONTAINER, GrantRight,
    RightTable, DomainKind, ContainerGrants, ContainerId, DEVICE_HANDLE, DIAGNOSTIC, EPTS,
    EXEC_CONTAINER, handoff, EXEC_RUNNING, EXTRA_VMS, EndpointIndex, ExtendedPageTable,
    FIND_CONTROL, FIND_DEVICE, FIND_NAMESPACE, FIND_RPC_ENDPOINT, FREE_PAGE_POOL, ForkState,
    GRANT, GRANT_PAGE_COUNT, GuestRam, LINUX_ID, MANAGER_HANDLES,
    MANAGER_VCPU, MEMORY_BASE, PagePoolReservation, MonitorLock, NAMESPACE_BASE, NicAssignment,
    ORIGINAL_VMS, Ordering, PAGE_BASE, PEER_ENDPOINTS, PEER_RPC_ENDPOINT_HANDLE, QUEUE_BASES, RAM,
    REMAINING_COUNT, REVOKE, RPC_ENDPOINT_BASE, RuntimeRequest, SET_QUANTUM, STOP_CONTAINER,
    THREADS, TIMER_EXIT, UNBIND_REPLY, UPSTREAM_PROCESS, VCPUS, VCPU_SCHEDULES, VM_COUNT,
    VM_SCHEDULES, VmId, WAIT, WAIT_HANDLE, affinity, rights, change_grant, cpu_storage,
    exec_arguments, exit_dispatch, guest_memory, guest_memory_layout, init_vcpu, initialize_image,
    pci_configuration, same_container, serial_progress_log, start_application_processors,
    thread_group, vcpu_lifecycle, vmx,
};

use toy_abi::resource_manager_calls::{HANDLE_MASK, IMPORT_BYTES, REGISTER_CONTROL, STAGE_IMAGE};

pub(super) struct ResourceManagerState {
    // One serialized control request. No running domain borrows this scratch.
    staged: [u8; IMPORT_BYTES],
    staged_len: usize,
    pub(super) runtime_pairs: usize,
    pub(super) storage: guest_memory::ServiceStoragePool<VM_COUNT>,
    vmcs_assignments: vcpu_lifecycle::VmcsAssignments<VCPUS>,
    containers: rights::ContainerTable<VM_COUNT>,
    exec_request: exec_arguments::ExecArguments,
    exec_receipts: [vcpu_lifecycle::ExecReceipt; VM_COUNT],
    page_pools: [Option<PagePoolReservation>; DOMAIN_KINDS.len()],
    dma_size: usize,
    created: [bool; VCPUS],
    cpu: vmx::VirtualCpu,
    ept: ExtendedPageTable,
    authority: RightTable<{ MANAGER_HANDLES }>,
}
pub(super) static MANAGER: MonitorLock<ResourceManagerState> = MonitorLock::new(ResourceManagerState {
    staged: [0; IMPORT_BYTES],
    staged_len: 0,
    runtime_pairs: 0,
    storage: guest_memory::ServiceStoragePool::new(),
    vmcs_assignments: vcpu_lifecycle::VmcsAssignments::new(),
    containers: rights::ContainerTable::new(),
    exec_request: exec_arguments::ExecArguments::new(),
    exec_receipts: [const { vcpu_lifecycle::ExecReceipt::new() }; VM_COUNT],
    page_pools: [None; DOMAIN_KINDS.len()],
    dma_size: 0,
    created: [false; VCPUS],
    cpu: vmx::VirtualCpu::new(),
    ept: ExtendedPageTable::new(),
    authority: RightTable::new(),
});
pub(super) static MANAGER_RAM: GuestRam = GuestRam::new();
static CONTROL: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

fn register_control(addr: usize) -> Option<()> {
    use toy_abi::resource_manager_calls::{CONTROL_BYTES, CONTROL_HEADER};
    if addr == 0 || addr % 4 != 0 { return None; }
    let bytes = MANAGER_RAM.low_bytes(addr, CONTROL_HEADER + CONTROL_BYTES)?;
    CONTROL.compare_exchange(0, addr, Ordering::Release, Ordering::Relaxed).ok()?;
    // Serial output is visible only to the host. No physical address is
    // returned to the guest or published in the container's memory.
    serial_progress_log::record(b"control-v3", bytes.as_ptr() as usize, CONTROL_BYTES as u32);
    Some(())
}

pub(super) fn control_pending() -> bool {
    let addr = CONTROL.load(Ordering::Acquire);
    addr != 0 && MANAGER_RAM.low_bytes(addr, 4).is_some_and(|bytes|
        bytes[0].load(Ordering::Acquire) != bytes[3].load(Ordering::Acquire))
}

impl ResourceManagerState {
    pub(super) fn configure(&mut self, hw: &vmx::VmxHardware, capacities: [usize; ORIGINAL_VMS]) -> Option<()> {
        self.authority.install(WAIT_HANDLE as usize, GrantRight::Wait)?;
        let all_cpus = start_application_processors::cpu_mask();
        for (vm, vcpus) in capacities.into_iter().enumerate() {
            let cpu_mask = if DOMAIN_KINDS[vm] == DomainKind::NicDriver {
                self.authority
                    .install(DEVICE_HANDLE, GrantRight::DeviceGrant { vm: VmId(vm) })?;
                1
            } else {
                all_cpus
            };
            for index in 0..GRANT_PAGE_COUNT {
                self.authority.install(
                    PAGE_BASE as usize + vm * GRANT_PAGE_COUNT + index,
                    GrantRight::Page { vm: VmId(vm), index },
                )?;
            }
            self.authority
                .install(NAMESPACE_BASE + vm, GrantRight::Namespace(VmId(vm)))?;
            self.authority
                .install(vm, GrantRight::Schedule { vm: VmId(vm), vcpus, cpu_mask })?;
        }
        for fork_vm in 0..guest_memory_layout::FORK_VM_COUNT {
            let vm = ORIGINAL_VMS + fork_vm;
            let handle = guest_memory_layout::FORK_VM_SCHEDULE + fork_vm;
            self.authority.install(
                handle,
                GrantRight::Schedule {
                    vm: VmId(vm),
                    vcpus: guest_memory_layout::FORK_VM_VCPU_COUNT,
                    cpu_mask: all_cpus,
                },
            )?;
            self.authority.install(
                handle + guest_memory_layout::FORK_VM_COUNT,
                GrantRight::Namespace(VmId(vm)),
            )?;
        }
        // A missing final allocation must never leave partial launch authority.
        let unavailable = guest_memory_layout::RUNTIME_EXTRA_PAIRS.checked_sub(self.runtime_pairs)?;
        let extra_vms = EXTRA_VMS.checked_sub(unavailable.checked_mul(2)?)?;
        for n in 0..extra_vms {
            let vm = UPSTREAM_PROCESS + n;
            let handle = guest_memory_layout::ADDITIONAL_SCHEDULE + n;
            self.authority.install(
                handle,
                GrantRight::Schedule {
                    vm: VmId(vm),
                    vcpus: 1,
                    cpu_mask: all_cpus,
                },
            )?;
            self.authority
                .install(handle + EXTRA_VMS, GrantRight::Namespace(VmId(vm)))?;
        }
        if guest_memory_layout::COMPANION_SERVICE {
            let client = if guest_memory_layout::PAIR_COPY {
                UPSTREAM_PROCESS
            } else {
                COMPANION_PROCESS
            };
            self.authority
                .install(MANAGER_HANDLES - 1, GrantRight::Signal(VmId(client)))?;
        }
        for endpoint_offset in 0..guest_memory_layout::ADDITIONAL_ENDPOINTS.checked_sub(unavailable)? {
            self.authority.install(
                PEER_RPC_ENDPOINT_HANDLE + PEER_ENDPOINTS + endpoint_offset,
                GrantRight::RpcEndpoint(EndpointIndex(guest_memory_layout::UPSTREAM_RPC_ENDPOINT_BASE + endpoint_offset)),
            )?;
        }
        for page_pool_index in 0..guest_memory::PAGE_POOLS.checked_sub(unavailable)? {
            self.authority
                .install(MEMORY_BASE + page_pool_index, GrantRight::PagePool(page_pool_index))?;
        }
        for endpoint_index in 0..guest_memory_layout::APPLICATION_ENDPOINTS {
            self.authority
                .install(RPC_ENDPOINT_BASE + endpoint_index, GrantRight::RpcEndpoint(EndpointIndex(endpoint_index)))?;
        }
        for endpoint_offset in 0..PEER_ENDPOINTS {
            self.authority.install(
                PEER_RPC_ENDPOINT_HANDLE + endpoint_offset,
                GrantRight::RpcEndpoint(EndpointIndex(guest_memory_layout::SOCKET_ENDPOINTS + endpoint_offset)),
            )?;
        }
        for id in 0..ORIGINAL_VMS {
            const RETIRE_BASE: usize = 40;
            const SIGNAL_BASE: usize = 11;
            self.authority
                .install(RETIRE_BASE + id, GrantRight::Retire(VmId(id)))?;
            self.authority
                .install(SIGNAL_BASE + id, GrantRight::Signal(VmId(id)))?;
        }
        self.ept.init(
            &MANAGER_RAM,
            DomainKind::ResourceManager,
            include_bytes!(concat!(env!("GUEST_DIR"), "/manager.elf")),
        )?;
        if CHECK_TABLES {
            self.ept.check_isolation(&MANAGER_RAM, DomainKind::ResourceManager);
        }
        self.cpu.init(
            hw,
            self.ept.pointer(),
            None,
            vmx::VmEntry::User(MANAGER_RAM.start(DomainKind::ResourceManager)),
            64000,
        )
    }
    fn reply_binding(&mut self, op: u32, value: u32) -> Option<u32> {
        if op == UNBIND_REPLY {
            vcpu_lifecycle::unbind_reply(&mut self.authority, value, |right| {
                RIGHT_TABLES.iter()
                    .any(|right_table| right_table.wait(|space| space.contains(right)))
            })?;
            return Some(0);
        }
        {
            let GrantRight::Schedule { vm: VmId(vm), .. } = self.authority.get(u64::from(op & HANDLE_MASK))? else {
                return None;
            };
            let GrantRight::RpcEndpoint(EndpointIndex(endpoint_index)) = self.authority.get(u64::from(value >> 8))? else {
                return None;
            };
            if CONTAINER_OWNER[vm].owner().is_some_and(|owner| self.containers.sealed(owner)) {
                return None;
            }
            let local_endpoint = RAM[vm].rpc_endpoints().local_reply_index(endpoint_index)?;
            if !DOMAIN_KINDS[vm].accepts_reply(local_endpoint, (value & 255) as usize, &DOMAIN_KINDS) {
                return None;
            }
        }
        vcpu_lifecycle::bind_reply(
            &mut self.authority,
            op & HANDLE_MASK,
            value,
            &QUEUE_BASES,
            &self.created,
        )?;
        Some(0)
    }
    fn transfer(&self, op: u32, operand: u32) -> Option<u32> {
        let t = rights::RightTransfer::resolve(&self.authority, u64::from(op & HANDLE_MASK), operand)?;
        let vm = t.vm.0;
        let right_table = RIGHT_TABLES.get(vm)?;
        if op & !HANDLE_MASK == REVOKE {
            let _closed = t
                .is_page()
                .then(|| VM_SCHEDULES[vm].translations.stop(start_application_processors::kick));
            right_table.wait(|space| {
                t.revoke(space, |index| {
                    EPTS[vm].wait(|ept| ept.set_grant(&RAM[vm], index, None))
                })
            })?;
        } else {
            let stopped = |VmId(target): VmId| CONTAINER_OWNER[target].owner()
                .is_some_and(|owner| self.containers.sealed(owner));
            if stopped(t.vm) || t.control_target().is_some_and(stopped)
            {
                return None;
            }
            right_table.wait(|space| t.grant(space))?;
        }
        Some(0)
    }
    // The manager stays on the boot CPU. Its VMCS remains active on that
    // CPU and run() selects it again after other vCPUs have used the CPU.
    fn create_container(&mut self, packet: u32) -> Option<ContainerId> {
        let (namespace, grants) = ContainerGrants::decode_launch(packet)?;
        let GrantRight::Namespace(owner @ VmId(vm)) = self.authority.get(namespace.into())? else {
            return None;
        };
        if !DOMAIN_KINDS[vm].uses_guest_kernel() || self.created[QUEUE_BASES[vm]]
            || CONTAINER_OWNER[vm].owner().is_some() {
            return None;
        }
        if guest_memory_layout::PRIVATE_ETHERNET && RAM.iter().enumerate().any(|(other, ram)|
            CONTAINER_OWNER[other].owner().is_some()
                && core::ptr::eq(ram.rpc_endpoints(), RAM[vm].rpc_endpoints())) {
            return None;
        }
        self.containers.create_with_grants(owner, &CONTAINER_OWNER[vm], grants)
    }

    fn attach_container_vm(&self, op: u32, namespace: u32) -> Option<()> {
        let (owner, grants) = self.containers.lookup(ContainerId::from_leaf(op)?)?;
        let GrantRight::Namespace(VmId(vm)) = self.authority.get(namespace.into())? else {
            return None;
        };
        let domain_kind = DOMAIN_KINDS[vm];
        let allowed = if op & !CONTAINER_TOKEN == ATTACH_SERVICE_VM {
            guest_memory_layout::PRIVATE_ETHERNET && domain_kind == DomainKind::Service
                && RAM[vm].rpc_endpoints().can_attach_service()
                && core::ptr::eq(RAM[vm].rpc_endpoints(), RAM[owner.0].rpc_endpoints())
        } else {
            domain_kind.uses_guest_kernel() && RAM[vm].same_container_resources(&RAM[owner.0])
                && (domain_kind.fork_vm_index().is_none() || grants.attach_fork_vm)
        };
        if !allowed { return None; }
        CONTAINER_OWNER[vm].claim(owner, self.containers.sealed(owner), self.created[QUEUE_BASES[vm]])
    }

    // The manager serializes grants. Taking each namespace lock also waits
    // for ring_doorbell to finish using any previously delegated binding.
    fn revoke_inbound_rights(&mut self, owner: usize) {
        for vm in 0..VM_COUNT {
            if !same_container(vm, owner) { continue; }
            let queues = QUEUE_BASES[vm]..QUEUE_BASES[vm + 1];
            for table in &RIGHT_TABLES {
                table.wait(|space| {
                    space.revoke_control_of(VmId(vm));
                    space.revoke_replies_to(queues.clone());
                });
            }
            self.authority.revoke_replies_to(queues);
        }
    }

    fn reclaim_container(&mut self, owner: usize) -> Option<()> {
        self.revoke_inbound_rights(owner);
        for (vm, right_table) in RIGHT_TABLES.iter().enumerate() {
            if !same_container(vm, owner) { continue; }
            let _closed =
                VM_SCHEDULES[vm].translations.stop(start_application_processors::kick);
            right_table.wait(|space| *space = RightTable::new());
            VM_SCHEDULES[vm].exec_generation.store(0, Ordering::Relaxed);
            VM_SCHEDULES[vm].executable.store(usize::MAX, Ordering::Relaxed);
            if !self.created[QUEUE_BASES[vm]] {
                continue;
            }
            if DOMAIN_KINDS[vm].uses_guest_kernel() {
                super::process_reclaim::discard(vm);
            }
            let page_pool_index = self.page_pools[vm].map(|lease| lease.page_pool_index);
            if let Some(pages) = EPTS[vm].wait(|ept| ept.reclaim(&RAM[vm], page_pool_index))? {
                self.storage.release(pages)?;
            }
            for id in QUEUE_BASES[vm]..QUEUE_BASES[vm + 1] {
                if !self.created[id] {
                    continue;
                }
                BELLS.reset_retired(id);
                VCPU_SCHEDULES[id].reply.clear();
                VCPU_SCHEDULES[id].cursor.store(0, Ordering::Relaxed);
                VCPU_SCHEDULES[id].futex.clear();
                cpu_storage(id)?.wait(|cpu| *cpu = vmx::VirtualCpu::new());
                VCPU_SCHEDULES[id].vmcs_index.store(VCPUS, Ordering::Release);
                self.vmcs_assignments.release(id)?;
            }
        }
        let mut reusable = false;
        // All member EPTs are gone. A service table may only be scrubbed
        // when no other container has a mapping into its private pages.
        for (vm, ram) in RAM.iter().enumerate() {
            if DOMAIN_KINDS[vm] != DomainKind::Service || !same_container(vm, owner) {
                continue;
            }
            let endpoints = ram.rpc_endpoints();
            let shared = RAM.iter().enumerate().any(|(other, guest)| {
                self.created[QUEUE_BASES[other]] && !same_container(other, owner)
                    && core::ptr::eq(guest.rpc_endpoints(), endpoints)
            });
            if !shared {
                endpoints.reset_retired();
                thread_group::release_deferred_helpers(endpoints);
                if self.created[QUEUE_BASES[vm]] {
                    endpoints.withdraw_ethernet()?;
                    endpoints.release_unmapped_peers(|pair| {
                        RAM.iter().enumerate().any(|(other, guest)| {
                            DOMAIN_KINDS[other] == DomainKind::Service
                                && self.created[QUEUE_BASES[other]]
                                && !same_container(other, owner)
                                && guest.rpc_endpoints().maps_pair(pair)
                        })
                    })?;
                }
                reusable = guest_memory_layout::PRIVATE_ETHERNET;

            }
        }
        if reusable {
            for vm in 0..VM_COUNT {
                if !same_container(vm, owner) { continue; }
                self.created[QUEUE_BASES[vm]..QUEUE_BASES[vm + 1]].fill(false);
                VM_SCHEDULES[vm].last_tsc.store(0, Ordering::Relaxed);
                VM_SCHEDULES[vm].placement.store(0, Ordering::Release);
                VM_SCHEDULES[vm].quantum.store(0, Ordering::Release);
            }
        }
        super::HANDOFFS[owner].reclaim();
        self.exec_receipts[owner] = vcpu_lifecycle::ExecReceipt::new();
        self.containers.finish_stop(
            VmId(owner),
            &CONTAINER_OWNER,
            &mut self.page_pools,
            &mut self.authority,
            |VmId(vm)| self.created[QUEUE_BASES[vm]],
        )?;
        Some(())
    }

    fn stop_container(&mut self, op: u32) -> Option<u32> {
        let Some(id) = ContainerId::from_leaf(op) else { return Some(u32::MAX) };
        let Some(VmId(owner)) = self.containers.stop(id, |VmId(vm)| {
            handoff(vm).managed_status.load(Ordering::Acquire) == EXEC_RUNNING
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
            .and_then(|id| self.containers.managed_exec_owner(id))?;
        let VmId(exec) = super::reserved_process(owner.0, super::LaunchGrants::EXEC_GROUP)?;
        if !self.exec_receipts[owner.0].available()
            || !guest_memory_layout::EXEC_CHILD
            || !self.created[QUEUE_BASES[exec]]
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
        self.exec_receipts[owner.0].started(pid);
        handoff(owner.0).managed_status.store(EXEC_RUNNING, Ordering::Relaxed);
        handoff(exec).lease.start();
        BELLS.tick();
        Some(pid)
    }

    fn stage_image(&mut self, addr: usize) -> Option<()> {
        self.staged_len = 0;
        let prefix = MANAGER_RAM.low_bytes(addr, 8)?;
        let len = usize::from_le_bytes(core::array::from_fn(|i| prefix[i].load(Ordering::Relaxed)));
        let target = self.staged.get_mut(..len)?;
        for (out, byte) in target.iter_mut().zip(MANAGER_RAM.low_bytes(addr, len)?) {
            *out = byte.load(Ordering::Relaxed);
        }
        // Treat all offsets, lengths and the executable choice as untrusted.
        // Parse only the private copy, including a recheck of its total length.
        let image = toy_abi::image_handoff::ImageHandoff::parse(target)?;
        self.exec_request.capture_image_launch(image.packet, image.path).ok()?;
        self.staged_len = len;
        serial_progress_log::record(b"staged", self.staged_len, image.executable.len() as u32);
        Some(())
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
        if matches!(op, REGISTER_CONTROL | STAGE_IMAGE) {
            let result = match op {
                REGISTER_CONTROL => register_control(value as usize),
                _ => self.stage_image(value as usize),
            };
            self.cpu.regs.gpr[..4].fill(0);
            if op == REGISTER_CONTROL {
                self.cpu.regs.gpr[1] = u64::from(!super::IMAGES[LINUX_ID].is_empty());
            }
            if result.is_none() { self.cpu.regs.gpr[0] = u64::from(u32::MAX); }
            return vmx::advance();
        }
        let (result, secondary_result) = match RuntimeRequest::decode(&self.authority, op, value) {
            Some(request) => self.runtime_call(hw, request)?,
            None => self.handle_right_call(nic, op, value)?,
        };
        if DIAGNOSTIC && result != u32::MAX {
            let offset = match op & !HANDLE_MASK {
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
                self.page_pools[vm].as_mut(),
                guest_memory::HeapBudget::pages(pages),
            ) {
                (Some(reservation), Some(budget)) if !self.created[QUEUE_BASES[vm]] => {
                    reservation.heap = budget;
                    0
                }
                _ => u32::MAX,
            },
            RuntimeRequest::Capacity { vcpus, cpu_mask } => {
                secondary_result = u32::try_from(cpu_mask & 0xffff_ffff).ok()?;
                u32::try_from(vcpus).ok()?
            }
            // Once a VMCS is attached to a CPU, changing its affinity requires
            // an explicit detach on that CPU. Placement is fixed at creation.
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

    fn load_staged(&mut self, vm: usize, argument: u16) -> Option<(usize, u64)> {
        let image = toy_abi::image_handoff::ImageHandoff::parse(&self.staged[..self.staged_len])?;
        if u64::from(argument) != guest_memory::launch_packet_limits::EXEC
            || image.limits.vcpus != 1 || image.cwd != b"/"
            || image.limits.memory_pages < (guest_memory::LINUX_END / 4096) as u64 {
            return None;
        }
        self.exec_request.capture_image_launch(image.packet, image.path).ok()?;
        RAM[vm].mount_runtime_files(image.directory, image.payload, image.limits.ipv4, image.limits.listen_port, image.limits.writable_pages)?;
        let loaded = super::initialize_address_space(vm, u64::from(argument), |ept, ram, kind| {
            ept.init_with_loader(ram, kind, image.executable, |path| image.resolve_executable(path))
        }).filter(|_| self.exec_request.install(&RAM[vm], 1).is_ok());
        // Failed launches have no attached service to retire the namespace.
        if loaded.is_none() {
            RAM[vm].rpc_endpoints().release_runtime_files();
        }
        loaded
    }

    fn create_vcpu(&mut self, hw: &vmx::VmxHardware, target: vcpu_lifecycle::VcpuRef, argument: u16, parked: bool) -> Option<u32> {
        let VmId(vm) = target.vm();
        let id = target.resolve(&QUEUE_BASES)?.0;
        let is_leader = target.is_leader();
        let eligible = if is_leader {
            (!DOMAIN_KINDS[vm].uses_guest_kernel()
                || (self.page_pools[vm].is_some()
                    && CONTAINER_OWNER[vm].owner().is_some()))
                && affinity(id) != 0
                && VM_SCHEDULES[vm].quantum.load(Ordering::Relaxed) != 0
        } else {
            self.created[QUEUE_BASES[vm]]
        };
        let service_unowned = guest_memory_layout::PRIVATE_ETHERNET
            && DOMAIN_KINDS[vm] == DomainKind::Service
            && CONTAINER_OWNER[vm].owner().is_none();
        let stopped = CONTAINER_OWNER[vm].owner()
            .is_some_and(|owner| self.containers.sealed(owner));
        if stopped || service_unowned || !eligible || *self.created.get(id)? {
            return Some(u32::MAX);
        }
        let _closed = VM_SCHEDULES[vm].translations.stop(start_application_processors::kick);
        let pointer = if is_leader {
            VM_SCHEDULES[vm].exit_code.store(u32::MAX, Ordering::Relaxed);
            if DOMAIN_KINDS[vm].uses_guest_kernel() {
                super::process_reclaim::prepare(vm);
            }
            if let Some(reservation) = self.page_pools[vm] {
                RAM[vm].assign_page_pool(reservation.page_pool_index)?;
                RAM[vm].set_heap_budget(reservation.heap);
            }
            if DOMAIN_KINDS[vm] == DomainKind::Service {
                self.storage.assign(&RAM[vm], super::service_image(vm)?)?;
            }
            let (size, pointer) = if DOMAIN_KINDS[vm].uses_guest_kernel() && super::IMAGES[LINUX_ID].is_empty() {
                let loaded = self.load_staged(vm, argument);
                self.staged[..self.staged_len].fill(0);
                self.staged_len = 0;
                let Some(loaded) = loaded else {
                    let pool = self.page_pools[vm]?.page_pool_index;
                    EPTS[vm].wait(|ept| ept.reclaim(&RAM[vm], Some(pool)))?;
                    return Some(u32::MAX);
                };
                loaded
            } else {
                initialize_image(vm, u64::from(argument), false)?
            };
            if DOMAIN_KINDS[vm] == DomainKind::NicDriver {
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
            .provision(false, is_leader && DOMAIN_KINDS[vm].fork_vm_index().is_none())?;
        self.created[id] = true;
        if is_leader {
            serial_progress_log::record(b"created", vm, id as u32);
            if guest_memory_layout::LAUNCH.monitor_serial && DOMAIN_KINDS[vm] == DomainKind::Service
                && guest_memory_layout::PRIVATE_ETHERNET && RAM[vm].rpc_endpoints().has_runtime_link()
            {
                let [rx, tx] = RAM[vm].rpc_endpoints().ethernet_pages()?;
                let [published, acknowledged, length, payload] = guest_memory_layout::RpcPage::FRAME_OFFSETS;
                serial_progress_log::record(b"ethernet-rx", rx, vm as u32);
                serial_progress_log::record(b"ethernet-tx", tx, vm as u32);
                serial_progress_log::record(b"ethernet-counters", published, acknowledged as u32);
                serial_progress_log::record(b"ethernet-frame", length, payload as u32);
            }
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

    fn activate_vcpu(&mut self, target: vcpu_lifecycle::VcpuRef, enabled: bool) -> Option<u32> {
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

    fn handle_right_call(&mut self, nic: &mut NicAssignment, op: u32, value: u32) -> Option<(u32, u32)> {
        let mut secondary_result = 0;
        let result = match op {
            _ if op & !HANDLE_MASK == FIND_CONTROL && value == 0 => {
                let (signal, retire) = self.authority.control_handles(u64::from(op & HANDLE_MASK));
                secondary_result = retire;
                signal
            }
            _ if op & !HANDLE_MASK == FIND_NAMESPACE && value == 0 => self
                .authority
                .namespace_for_schedule(u64::from(op & HANDLE_MASK))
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
                ContainerId::from_leaf(op)
                    .and_then(|id| self.containers.managed_exec_owner(id))
                    .and_then(|VmId(owner)| {
                        let result = handoff(owner).managed_status.load(Ordering::Acquire);
                        self.exec_receipts[owner].status(value, result)
                    })
                    .unwrap_or(u32::MAX)
            }
            _ if op == FREE_PAGE_POOL && value == 0 => {
                self.authority.free_page_pool().unwrap_or(u32::MAX)
            }
            _ if matches!(op & !HANDLE_MASK, ASSIGN_MEMORY | CANCEL_MEMORY) => {
                match self.authority.get(u64::from(op & HANDLE_MASK)) {
                    Some(GrantRight::Namespace(VmId(vm)))
                        if DOMAIN_KINDS[vm].uses_guest_kernel() && !self.created[QUEUE_BASES[vm]] =>
                    {
                        let reservation = &mut self.page_pools[vm];
                        if op & !HANDLE_MASK == ASSIGN_MEMORY {
                            PagePoolReservation::reserve(
                                reservation,
                                &mut self.authority,
                                value as usize,
                            )
                        } else {
                            PagePoolReservation::cancel(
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
            _ if op & !HANDLE_MASK == FIND_DEVICE && value == 0 => self
                .authority
                .device_grant(u64::from(op & HANDLE_MASK))
                .unwrap_or(u32::MAX),
            _ if op & !HANDLE_MASK == ASSIGN_DEVICE => self.assign_device(nic, op, value),
            _ if op & !HANDLE_MASK == BIND_REPLY || op == UNBIND_REPLY => {
                self.reply_binding(op, value).unwrap_or(u32::MAX)
            }
            _ if matches!(op & !HANDLE_MASK, GRANT | REVOKE) => {
                self.transfer(op, value).unwrap_or(u32::MAX)
            }
            _ => u32::MAX,
        };
        Some((result, secondary_result))
    }

    fn assign_device(&mut self, nic: &mut NicAssignment, op: u32, value: u32) -> u32 {
        let ns = u64::from(op & HANDLE_MASK);
        match self.authority.get(ns) {
            Some(GrantRight::Namespace(VmId(vm)))
                if DOMAIN_KINDS[vm] == DomainKind::NicDriver && VM_SCHEDULES[vm].remaining.load(Ordering::Relaxed) != 0 =>
            {
                RIGHT_TABLES[vm]
                    .wait(|dest| {
                        let mut issuer = self.authority;
                        let mut target = *dest;
                        rights::assign_device(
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
