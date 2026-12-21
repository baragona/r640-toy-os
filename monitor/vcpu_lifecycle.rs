#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Decode resource-manager requests and track admission for each vCPU.
use super::{
    rights::{GrantRight, RightTable, EndpointIndex, VcpuId, VmId},
    resource_manager_calls::*,
};

use super::guest_memory_layout::EXTRA_REPLIES;
fn reply_handle(EndpointIndex(endpoint_index): EndpointIndex) -> Option<usize> {
    use super::guest_memory_layout::{PEER_ENDPOINTS, APPLICATION_ENDPOINTS, SOCKET_ENDPOINTS};
    // RpcEndpoint identities retain the bank stride, but only live endpoints
    // need a slot in the manager's right namespace.
    let index = if endpoint_index < APPLICATION_ENDPOINTS {
        endpoint_index
    } else if endpoint_index >= super::guest_memory_layout::UPSTREAM_RPC_ENDPOINT_BASE {
        let offset = endpoint_index - super::guest_memory_layout::UPSTREAM_RPC_ENDPOINT_BASE;
        if offset >= super::guest_memory_layout::ADDITIONAL_ENDPOINTS { return None; }
        APPLICATION_ENDPOINTS + PEER_ENDPOINTS + offset
    } else {
        let peer = endpoint_index.checked_sub(SOCKET_ENDPOINTS)?;
        if peer >= PEER_ENDPOINTS { return None; }
        APPLICATION_ENDPOINTS + peer
    };
    Some(if index < 4 { 16 + index } else { EXTRA_REPLIES + index - 4 })
}

/// A VM-local vCPU number paired with the VM that granted it.
/// Only a schedule right can authorize a target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VcpuRef {
    vm: VmId,
    index: usize,
}

impl VcpuRef {
    fn new(vm: VmId, index: usize, count: usize) -> Option<Self> {
        (index < count).then_some(Self { vm, index })
    }

    pub(crate) fn vm(self) -> VmId { self.vm }
    pub(crate) fn local_index(self) -> usize { self.index }
    pub(crate) fn is_leader(self) -> bool { self.index == 0 }

    pub(crate) fn resolve(self, bases: &[usize]) -> Option<VcpuId> {
        bases.get(self.vm.0)?.checked_add(self.index).map(VcpuId)
    }
}

#[test]
fn vcpu_ref_resolves_relative_to_its_vm() {
    let target = VcpuRef::new(VmId(1), 1, 2).unwrap();
    assert_eq!(target.resolve(&[0, 4]), Some(VcpuId(5)));
    assert_eq!(target.resolve(&[0]), None);
    assert_eq!(target.resolve(&[0, usize::MAX]), None);
    assert_eq!(VcpuRef::new(VmId(1), 2, 2), None);
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RuntimeRequest {
    Wait,
    Count(VmId),
    ExitStatus(VmId),
    Create { target: VcpuRef, argument: u16, parked: bool },
    Activate { target: VcpuRef, enabled: bool },
    Page { vm: VmId, index: usize, writable: Option<bool> },
    HeapPages { vm: VmId, pages: u32 },
    Capacity { vcpus: usize, cpu_mask: usize },
    Placement { vm: VmId, mask: usize },
    Quantum { vm: VmId, ticks: u32 },
}

impl RuntimeRequest {
    pub(crate) fn decode<const S: usize>(space: &RightTable<S>, op: u32, value: u32) -> Option<Self> {
        if matches!(op & !HANDLE_MASK, MAP_READ | MAP_WRITE | UNMAP) {
            let GrantRight::Namespace(vm) = space.get(u64::from(op & HANDLE_MASK))? else { return None };
            let GrantRight::Page { vm: owner, index } = space.get(u64::from(value))? else { return None };
            if vm != owner || index >= GRANT_PAGE_COUNT { return None; }
            return Some(Self::Page { vm, index, writable: match op & !HANDLE_MASK {
                MAP_READ => Some(false), MAP_WRITE => Some(true), _ => None,
            }});
        }
        match (op & !HANDLE_MASK, space.get(u64::from(op & HANDLE_MASK))?) {
            (CREATE_VM, GrantRight::Namespace(vm))
                if matches!(space.get(u64::from(value & HANDLE_MASK)), Some(GrantRight::Schedule { vm: owner, vcpus: 1.., .. }) if owner == vm) =>
                Some(Self::Create { target: VcpuRef { vm, index: 0 }, argument: ((value & !CREATE_PARKED) >> HANDLE_BITS) as u16, parked: value & CREATE_PARKED != 0 }),
            (CREATE_VCPU, GrantRight::Schedule { vm, vcpus, .. }) if value > 0 =>
                Some(Self::Create { target: VcpuRef::new(vm, value as usize, vcpus)?, argument: 0, parked: false }),
            (SUSPEND | RESUME, GrantRight::Schedule { vm, vcpus, .. }) =>
                Some(Self::Activate { target: VcpuRef::new(vm, value as usize, vcpus)?, enabled: op & !HANDLE_MASK == RESUME }),
            (WAIT, GrantRight::Wait) => Some(Self::Wait),
            (EXIT_STATUS, GrantRight::Schedule { vm, .. }) => Some(Self::ExitStatus(vm)),
            (REMAINING_COUNT, GrantRight::Schedule { vm, .. }) => Some(Self::Count(vm)),
            (SET_HEAP_PAGES, GrantRight::Namespace(vm)) => Some(Self::HeapPages { vm, pages: value }),
            (CAPACITY, GrantRight::Schedule { vcpus, cpu_mask, .. }) => Some(Self::Capacity { vcpus, cpu_mask }),
            (USE_GRANTED_CPUS, GrantRight::Schedule { vm, cpu_mask, .. }) if value == 0 && cpu_mask != 0 =>
                Some(Self::Placement { vm, mask: cpu_mask }),
            (SET_AFFINITY, GrantRight::Schedule { vm, cpu_mask, .. }) if value != 0 && usize::try_from(value).ok()? & !cpu_mask == 0 =>
                Some(Self::Placement { vm, mask: usize::try_from(value).ok()? }),
            (SET_QUANTUM, GrantRight::Schedule { vm, .. }) if value != 0 =>
                Some(Self::Quantum { vm, ticks: value }),
            _ => None,
        }
    }
}

// A slot starts vacant. Retirement is terminal until its VMCS is explicitly
// provisioned again. Each transition is atomic with a simultaneous retirement.
pub(crate) struct VcpuAdmission(core::sync::atomic::AtomicU8);
impl VcpuAdmission {
    // A live slot may independently be enabled by its manager and have a
    // context ready to execute. Vacant and retiring slots carry neither bit.
    const VACANT: u8 = 0;
    const LIVE: u8 = 1;
    const ENABLED: u8 = 2;
    const READY: u8 = 4;
    const RETIRING: u8 = 8;

    pub(crate) const fn new() -> Self { Self(core::sync::atomic::AtomicU8::new(Self::VACANT)) }

    pub(crate) fn provision(&self, enabled: bool, ready: bool) -> Option<()> {
        use core::sync::atomic::Ordering::*;
        let initial = Self::LIVE | u8::from(enabled) * Self::ENABLED | u8::from(ready) * Self::READY;
        self.0.compare_exchange(Self::VACANT, initial, AcqRel, Acquire).ok().map(|_| ())
    }
    pub(crate) fn request_retirement(&self) -> Option<()> {
        use core::sync::atomic::Ordering::*;
        self.0.fetch_update(AcqRel, Acquire, |state| {
            (state != Self::VACANT).then_some(Self::RETIRING)
        }).ok().map(|_| ())
    }
    pub(crate) fn retiring(&self) -> bool {
        self.0.load(core::sync::atomic::Ordering::Acquire) == Self::RETIRING
    }
    pub(crate) fn retire(&self) { self.0.store(Self::VACANT, core::sync::atomic::Ordering::Release); }

    fn update_live(&self, flag: u8, set: bool) -> Option<()> {
        use core::sync::atomic::Ordering::*;
        self.0.fetch_update(AcqRel, Acquire, |state| {
            (state & Self::LIVE != 0).then_some(if set { state | flag } else { state & !flag })
        }).ok().map(|_| ())
    }
    pub(crate) fn set_context_ready(&self, ready: bool) { let _ = self.update_live(Self::READY, ready); }
    pub(crate) fn runnable(&self) -> bool {
        self.0.load(core::sync::atomic::Ordering::Acquire) == (Self::LIVE | Self::ENABLED | Self::READY)
    }
    pub(crate) fn activate(&self, enabled: bool) -> Option<()> { self.update_live(Self::ENABLED, enabled) }
}

// Both object identities come from manager rights. The operand names
// an endpoint handle and a VM-local vCPU slot, never a global vCPU number.
pub(crate) fn bind_reply<const S: usize>(
    authority: &mut RightTable<S>, schedule: u32, operand: u32, bases: &[usize], created: &[bool],
) -> Option<()> {
    let GrantRight::Schedule { vm, vcpus, .. } = authority.get(u64::from(schedule))? else { return None };
    let GrantRight::RpcEndpoint(endpoint_index) = authority.get(u64::from(operand >> 8))? else { return None };
    let vcpu_index = (operand & 255) as usize;
    let vcpu = VcpuRef::new(vm, vcpu_index, vcpus)?.resolve(bases)?;
    if !*created.get(vcpu.0)? { return None; }
    authority.install(reply_handle(endpoint_index)?, GrantRight::Reply { endpoint_index, vcpu })
}

// Only the manager grants rights into guest namespaces. Its single
// command stream serializes the delegated-copy check with grants and revokes.
pub(crate) fn unbind_reply<const S: usize>(
    authority: &mut RightTable<S>, endpoint_handle: u32, delegated: impl FnOnce(GrantRight) -> bool,
) -> Option<()> {
    let GrantRight::RpcEndpoint(endpoint_index) = authority.get(u64::from(endpoint_handle))? else { return None };
    let handle_index = reply_handle(endpoint_index)?;
    let right = authority.get(handle_index as u64)?;
    if !matches!(right, GrantRight::Reply { endpoint_index: bound, .. } if bound == endpoint_index) || delegated(right) {
        return None;
    }
    authority.remove(handle_index, right)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn creating_a_vm_requires_its_namespace_and_matching_schedule() {
        let mut right_table = RightTable::<3>::new();
        right_table.install(0, GrantRight::Namespace(VmId(1))).unwrap();
        right_table.install(1, GrantRight::Schedule { vm: VmId(1), vcpus: 1, cpu_mask: 1 }).unwrap();
        right_table.install(2, GrantRight::Schedule { vm: VmId(2), vcpus: 1, cpu_mask: 1 }).unwrap();
        assert_eq!(RuntimeRequest::decode(&right_table, CREATE_VM, 1), Some(RuntimeRequest::Create { target: VcpuRef { vm: VmId(1), index: 0 }, argument: 0, parked: false }));
        for (op, value) in [(CREATE_VM, 2), (CREATE_VM | 1, 1), (CREATE_VM, u32::MAX)] {
            assert_eq!(RuntimeRequest::decode(&right_table, op, value), None);
        }
    }
    #[test]
    fn creation_publishes_only_the_requested_initial_state() {
        let admission = VcpuAdmission::new();
        admission.set_context_ready(true);
        admission.provision(false, true).unwrap();
        assert!(!admission.runnable());
        assert!(admission.provision(true, true).is_none());
        assert!(!admission.runnable());
        admission.activate(true).unwrap();
        assert!(admission.runnable());
        admission.request_retirement().unwrap();
        admission.set_context_ready(true);
        assert!(admission.retiring());
        admission.retire();
        admission.set_context_ready(true);
        admission.provision(true, false).unwrap();
        assert!(!admission.runnable());
    }

    #[test]
    fn publishing_a_context_cannot_resume_a_suspended_vcpu() {
        let admission = VcpuAdmission::new();
        admission.provision(true, false).unwrap();
        assert!(!admission.runnable());
        admission.activate(false).unwrap();
        admission.set_context_ready(true);
        assert!(!admission.runnable());
        admission.activate(true).unwrap();
        assert!(admission.runnable());
        admission.set_context_ready(false);
        assert!(!admission.runnable());
    }
    #[test]
    fn runtime_creation_requires_a_secondary_entry_in_the_scheduling_grant() {
        let mut right_table = RightTable::<2>::new();
        right_table.install(1, GrantRight::Schedule { vm: VmId(4), vcpus: 3, cpu_mask: 1 }).unwrap();
        assert_eq!(RuntimeRequest::decode(&right_table, CREATE_VCPU | 1, 2),
            Some(RuntimeRequest::Create { target: VcpuRef { vm: VmId(4), index: 2 }, argument: 0, parked: false }));
        for (op, vcpu_index) in [(CREATE_VCPU, 1), (CREATE_VCPU | 1, 0),
                           (CREATE_VCPU | 1, 3), (CREATE_VCPU | 1, u32::MAX)] {
            assert_eq!(RuntimeRequest::decode(&right_table, op, vcpu_index), None);
        }
    }
    #[test]
    fn creation_distinguishes_handles_with_identical_low_bytes() {
        let mut rights = RightTable::<258>::new();
        for (base, vm) in [(0, VmId(1)), (256, VmId(2))] {
            rights.install(base, GrantRight::Namespace(vm)).unwrap();
            rights.install(base + 1, GrantRight::Schedule { vm, vcpus: 1, cpu_mask: 1 }).unwrap();
        }
        let operand = create_operand(257, u16::MAX, false);
        assert_eq!(RuntimeRequest::decode(&rights, CREATE_VM | 256, operand),
            Some(RuntimeRequest::Create { target: VcpuRef { vm: VmId(2), index: 0 }, argument: u16::MAX, parked: false }));
        assert_eq!(RuntimeRequest::decode(&rights, CREATE_VM, operand), None);
        assert_eq!(RuntimeRequest::decode(&rights, CREATE_VM | 256, create_operand(1, 0, true)), None);
    }
    #[test]
    fn creation_options_require_matching_grants_and_reject_reserved_bits() {
        let mut right_table = RightTable::<3>::new();
        right_table.install(0, GrantRight::Namespace(VmId(1))).unwrap();
        right_table.install(1, GrantRight::Schedule { vm: VmId(1), vcpus: 1, cpu_mask: 1 }).unwrap();
        let operand = create_operand(1, u16::MAX, true);
        assert_eq!(RuntimeRequest::decode(&right_table, CREATE_VM, operand),
            Some(RuntimeRequest::Create { target: VcpuRef { vm: VmId(1), index: 0 }, argument: u16::MAX, parked: true }));
        assert_eq!(RuntimeRequest::decode(&right_table, CREATE_VM | (1 << HANDLE_BITS), operand), None);
        assert_eq!(RuntimeRequest::decode(&right_table, CREATE_VM, create_operand(2, 5, true)), None);
    }
    #[test]
    fn retirement_of_a_suspended_entry_cannot_be_cancelled_by_a_resume() {
        let admission = VcpuAdmission::new();
        assert!(admission.request_retirement().is_none());
        admission.provision(true, true).unwrap();
        admission.activate(false).unwrap();
        admission.request_retirement().unwrap();
        assert!(admission.retiring());
        assert!(admission.activate(true).is_none());
        assert!(!admission.runnable());
        admission.retire();
        assert!(!admission.retiring());
        assert!(admission.request_retirement().is_none());
    }
    #[test]
    fn suspension_cannot_activate_a_vacant_or_retired_entry() {
        let admission = VcpuAdmission::new();
        assert_eq!(admission.activate(true), None);
        admission.provision(true, true).unwrap();
        assert!(admission.runnable());
        admission.activate(false).unwrap();
        assert!(!admission.runnable());
        admission.activate(true).unwrap();
        assert!(admission.runnable());
        admission.retire();
        assert_eq!(admission.activate(true), None);
        assert!(!admission.runnable());
        let mut right_table = RightTable::<2>::new();
        right_table.install(1, GrantRight::Schedule { vm: VmId(4), vcpus: 2, cpu_mask: 1 }).unwrap();
        assert_eq!(RuntimeRequest::decode(&right_table, SUSPEND | 1, 1), Some(RuntimeRequest::Activate { target: VcpuRef { vm: VmId(4), index: 1 }, enabled: false }));
        assert_eq!(RuntimeRequest::decode(&right_table, RESUME | 1, 2), None);
        assert_eq!(RuntimeRequest::decode(&right_table, SUSPEND, 0), None);
    }

    #[test]
    fn a_mapping_requires_the_matching_namespace_and_owned_frame() {
        let mut right_table = RightTable::<4>::new();
        right_table.install(0, GrantRight::Namespace(VmId(3))).unwrap();
        right_table.install(1, GrantRight::Namespace(VmId(1))).unwrap();
        right_table.install(2, GrantRight::Page { vm: VmId(3), index: 2 }).unwrap();
        for (op, writable) in [(MAP_READ, Some(false)), (MAP_WRITE, Some(true)), (UNMAP, None)] {
            assert_eq!(RuntimeRequest::decode(&right_table, op, 2), Some(RuntimeRequest::Page { vm: VmId(3), index: 2, writable }));
            assert_eq!(RuntimeRequest::decode(&right_table, op | 1, 2), None);
            assert_eq!(RuntimeRequest::decode(&right_table, op, 3), None);
        }
    }
    #[test]
    fn binding_requires_endpoint_index_and_schedule_rights_and_a_created_local_entry() {
        let mut right_table = RightTable::<48>::new();
        right_table.install(0, GrantRight::Schedule { vm: VmId(1), vcpus: 2, cpu_mask: 1 }).unwrap();
        right_table.install(45, GrantRight::RpcEndpoint(EndpointIndex(0))).unwrap();
        let created = [true, false, true, true];
        for (schedule, operand) in [(1, 45 << 8), (0, 44 << 8), (0, 45 << 8), (0, 45 << 8 | 2)] {
            assert_eq!(bind_reply(&mut right_table, schedule, operand, &[0, 1], &created), None);
            assert_eq!(right_table.get(16), None);
        }
        assert_eq!(bind_reply(&mut right_table, 0, 45 << 8 | 1, &[0, 1], &created), Some(()));
        assert_eq!(right_table.get(16), Some(GrantRight::Reply { endpoint_index: EndpointIndex(0), vcpu: VcpuId(2) }));
        assert_eq!(bind_reply(&mut right_table, 0, 45 << 8 | 1, &[0, 1], &created), None);
    }
    #[test]
    fn rebinding_requires_revocation_of_every_delegated_copy() {
        const ENDPOINT: u32 = 300;
        let mut issuer = RightTable::<301>::new();
        issuer.install(0, GrantRight::Schedule { vm: VmId(0), vcpus: 2, cpu_mask: 1 }).unwrap();
        issuer.install(6, GrantRight::Namespace(VmId(0))).unwrap();
        issuer.install(ENDPOINT as usize, GrantRight::RpcEndpoint(EndpointIndex(0))).unwrap();
        let mut receiver = RightTable::<2>::new();
        bind_reply(&mut issuer, 0, ENDPOINT << 8, &[0], &[true; 2]).unwrap();
        let aliases = [0, 1].map(|handle_index|
            super::super::rights::RightTransfer::resolve(&issuer, 6, 16 << 8 | handle_index).unwrap());
        for alias in &aliases { alias.grant(&mut receiver).unwrap(); }
        for alias in &aliases {
            assert!(unbind_reply(&mut issuer, ENDPOINT, |r| receiver.contains(r)).is_none());
            alias.revoke(&mut receiver, |_| unreachable!()).unwrap();
        }
        assert!(unbind_reply(&mut issuer, 16, |_| false).is_none());
        unbind_reply(&mut issuer, ENDPOINT, |r| receiver.contains(r)).unwrap();
        bind_reply(&mut issuer, 0, ENDPOINT << 8 | 1, &[0], &[true; 2]).unwrap();
        assert_eq!(issuer.get(16), Some(GrantRight::Reply { endpoint_index: EndpointIndex(0), vcpu: VcpuId(1) }));
        assert_eq!(receiver.get(0), None);
        assert_eq!(receiver.get(1), None);
    }
    #[test]
    fn runtime_requests_resolve_the_object_from_the_right() {
        let mut right_table = RightTable::<3>::new();
        right_table.install(2, GrantRight::Schedule { vm: VmId(4), vcpus: 2, cpu_mask: 3 }).unwrap();
        right_table.install(0, GrantRight::Wait).unwrap();
        assert_eq!(RuntimeRequest::decode(&right_table, WAIT, 0), Some(RuntimeRequest::Wait));
        assert_eq!(RuntimeRequest::decode(&right_table, EXIT_STATUS | 2, 0), Some(RuntimeRequest::ExitStatus(VmId(4))));
        assert_eq!(RuntimeRequest::decode(&right_table, EXIT_STATUS, 0), None);
        assert_eq!(RuntimeRequest::decode(&right_table, REMAINING_COUNT | 2, 0), Some(RuntimeRequest::Count(VmId(4))));
        assert_eq!(RuntimeRequest::decode(&right_table, SET_QUANTUM | 2, 17), Some(RuntimeRequest::Quantum { vm: VmId(4), ticks: 17 }));
        for (op, value) in [(WAIT | 2, 0), (SET_QUANTUM, 17), (SET_QUANTUM | 2, 0),
                            (SET_AFFINITY | 2, 4), (REMAINING_COUNT | 1, 0)] {
            assert_eq!(RuntimeRequest::decode(&right_table, op, value), None);
        }
    }
    #[test]
    fn grant_placement_includes_high_cpus_without_widening_a_subset() {
        let mut table = RightTable::<2>::new();
        let vm = VmId(0);
        let cpu_mask = (1usize << 62) | 1;
        table.install(1, GrantRight::Schedule { vm, vcpus: 1, cpu_mask }).unwrap();
        assert_eq!(RuntimeRequest::decode(&table, USE_GRANTED_CPUS | 1, 0),
            Some(RuntimeRequest::Placement { vm, mask: cpu_mask }));
        assert_eq!(RuntimeRequest::decode(&table, USE_GRANTED_CPUS | 1, 1), None);
        assert_eq!(RuntimeRequest::decode(&table, USE_GRANTED_CPUS, 0), None);
        assert_eq!(RuntimeRequest::decode(&table, SET_AFFINITY | 1, 1),
            Some(RuntimeRequest::Placement { vm, mask: 1 }));
        assert_eq!(RuntimeRequest::decode(&table, SET_AFFINITY | 1, 2), None);
    }

    #[test]
    fn runtime_placement_and_capacity_require_the_referenced_scheduling_grant() {
        let mut right_table = RightTable::<4>::new();
        right_table.install(
            2,
            GrantRight::Schedule {
                vm: VmId(0),
                vcpus: 3,
                cpu_mask: 0b101,
            },
        )
        .unwrap();
        right_table.install(0, GrantRight::Wait).unwrap();
        assert_eq!(RuntimeRequest::decode(&right_table, CAPACITY | 2, 0), Some(RuntimeRequest::Capacity { vcpus: 3, cpu_mask: 0b101 }));
        assert_eq!(RuntimeRequest::decode(&right_table, CAPACITY, 0), None);
        for mask in 0..8 {
            let expected = matches!(mask, 1 | 4 | 5).then_some(RuntimeRequest::Placement { vm: VmId(0), mask: mask as usize });
            assert_eq!(RuntimeRequest::decode(&right_table, SET_AFFINITY | 2, mask), expected);
            assert_eq!(RuntimeRequest::decode(&right_table, SET_AFFINITY, mask), None);
        }
    }
}

/// One receipt per owner. Observing a terminal status frees the lease for
/// another managed launch without invalidating repeated reads of this PID.
pub(crate) enum ExecReceipt {
    Empty,
    Pending(u32),
    Observed(u32, u32),
}

impl ExecReceipt {
    pub(crate) const fn new() -> Self { Self::Empty }
    pub(crate) fn available(&self) -> bool { !matches!(self, Self::Pending(_)) }
    pub(crate) fn started(&mut self, pid: u32) { *self = Self::Pending(pid); }
    pub(crate) fn status(&mut self, pid: u32, status: u32) -> Option<u32> {
        match *self {
            Self::Pending(current) if current == pid => {
                if status != EXEC_RUNNING { *self = Self::Observed(pid, status); }
                Some(status)
            }
            Self::Observed(current, result) if current == pid => Some(result),
            Self::Empty | Self::Pending(_) | Self::Observed(..) => None,
        }
    }
}

#[test]
fn managed_exec_is_independent_across_container_owners() {
    use super::fork_state::ProcessHandoff;
    let owners = [const { ProcessHandoff::new() }; 2];
    let mut receipts = [const { ExecReceipt::new() }; 2];
    for (i, owner) in owners.iter().enumerate() {
        receipts[i].started(40 + i as u32);
        owner.managed_status.store(EXEC_RUNNING, core::sync::atomic::Ordering::Relaxed);
    }
    let read = |receipts: &mut [ExecReceipt; 2], i: usize, pid| {
        receipts[i].status(pid, owners[i].managed_status.load(core::sync::atomic::Ordering::Acquire))
    };
    owners[1].managed_status.store(7, core::sync::atomic::Ordering::Release);
    assert_eq!(read(&mut receipts, 0, 41), None);
    assert_eq!(read(&mut receipts, 1, 40), None);
    assert!(!receipts[1].available());
    assert_eq!(read(&mut receipts, 1, 41), Some(7));
    assert!(receipts[1].available());
    owners[1].reclaim();
    receipts[1] = ExecReceipt::new();
    assert_eq!(read(&mut receipts, 1, 41), None);
    assert_eq!(read(&mut receipts, 0, 40), Some(EXEC_RUNNING));
    assert!(!receipts[0].available());
    owners[0].managed_status.store(EXEC_FAULTED, core::sync::atomic::Ordering::Release);
    assert_eq!(read(&mut receipts, 0, 40), Some(EXEC_FAULTED));
}

#[test]
fn only_the_matching_terminal_receipt_releases_the_exec_entry() {
    let mut receipt = ExecReceipt::new();
    assert!(receipt.available());
    receipt.started(21);
    assert_eq!(receipt.status(21, EXEC_RUNNING), Some(EXEC_RUNNING));
    assert_eq!(receipt.status(22, 0), None);
    assert!(!receipt.available());
    assert_eq!(receipt.status(21, EXEC_FAULTED), Some(EXEC_FAULTED));
    assert!(receipt.available());
    assert_eq!(receipt.status(21, EXEC_FAULTED), Some(EXEC_FAULTED));
    receipt.started(22);
    assert_eq!(receipt.status(21, 0), None);
    assert!(!receipt.available());
    assert_eq!(receipt.status(22, 0), Some(0));
    assert!(receipt.available());
}

#[test]
fn manager_reply_entries_pack_only_configured_endpoints() {
    use super::guest_memory_layout::{PEER_ENDPOINTS, APPLICATION_ENDPOINTS, SOCKET_ENDPOINTS};
    use super::guest_memory_layout::{UPSTREAM_RPC_ENDPOINT_BASE, ADDITIONAL_ENDPOINTS};
    let end = EXTRA_REPLIES + APPLICATION_ENDPOINTS + PEER_ENDPOINTS + ADDITIONAL_ENDPOINTS - 4;
    assert_eq!(end, super::guest_memory_layout::REPLY_END);
    let expected = (16..20).chain(EXTRA_REPLIES..end);
    let rpc_endpoints = (0..APPLICATION_ENDPOINTS).chain(SOCKET_ENDPOINTS..SOCKET_ENDPOINTS + PEER_ENDPOINTS)
        .chain(UPSTREAM_RPC_ENDPOINT_BASE..UPSTREAM_RPC_ENDPOINT_BASE + ADDITIONAL_ENDPOINTS);
    assert!(rpc_endpoints.map(EndpointIndex).map(reply_handle).eq(expected.map(Some)));
    for gap in APPLICATION_ENDPOINTS..SOCKET_ENDPOINTS { assert_eq!(reply_handle(EndpointIndex(gap)), None); }
    for gap in SOCKET_ENDPOINTS + PEER_ENDPOINTS..UPSTREAM_RPC_ENDPOINT_BASE { assert_eq!(reply_handle(EndpointIndex(gap)), None); }
    assert_eq!(reply_handle(EndpointIndex(UPSTREAM_RPC_ENDPOINT_BASE + ADDITIONAL_ENDPOINTS)), None);
    assert_eq!(reply_handle(EndpointIndex(usize::MAX)), None);
}

#[test]
fn reply_grants_keep_handle_bits_above_the_low_byte() {
    use super::rights::RightTransfer;
    let mut issuer = RightTable::<257>::new();
    let mut service = RightTable::<8>::new();
    issuer.install(0, GrantRight::Namespace(VmId(3))).unwrap();
    let right = GrantRight::Reply { endpoint_index: EndpointIndex(42), vcpu: VcpuId(5) };
    issuer.install(256, right).unwrap();
    let (_, reply) = issuer.endpoint_handles(EndpointIndex(42));
    assert_eq!(reply, 256);
    let transfer = RightTransfer::resolve(&issuer, 0, reply << 8 | 7).unwrap();
    transfer.grant(&mut service).unwrap();
    assert_eq!(service.get(7), Some(right));
    transfer.revoke(&mut service, |_| unreachable!()).unwrap();
    assert_eq!(service.get(7), None);
}

// One manager allocates and returns slots. A queue id stays stable even when
// a different vCPU later receives the same physical VMCS page.
pub(crate) struct VmcsAssignments<const N: usize>([usize; N]);

impl<const N: usize> VmcsAssignments<N> {
    pub(crate) const fn new() -> Self {
        Self([N; N])
    }

    pub(crate) fn lookup(&self, id: usize) -> Option<usize> {
        let vmcs_index = *self.0.get(id)?;
        (vmcs_index < N).then_some(vmcs_index)
    }

    pub(crate) fn allocate(&mut self, id: usize) -> Option<usize> {
        if self.lookup(id).is_some() { return None; }
        let mut used = [false; N];
        for i in 0..N {
            if let Some(vmcs_index) = self.lookup(i) { used[vmcs_index] = true; }
        }
        let vmcs_index = used.iter().position(|busy| !busy)?;
        *self.0.get_mut(id)? = vmcs_index;
        Some(vmcs_index)
    }

    pub(crate) fn release(&mut self, id: usize) -> Option<()> {
        self.lookup(id)?;
        *self.0.get_mut(id)? = N;
        Some(())
    }
}

#[test]
fn cleared_vmcs_storage_can_move_to_a_different_queue() {
    let mut assignments = VmcsAssignments::<3>::new();
    let a = assignments.allocate(2).unwrap();
    let b = assignments.allocate(0).unwrap();
    assert_ne!(a, b);
    assert!(assignments.allocate(2).is_none());
    assignments.release(2).unwrap();
    assert_eq!(assignments.allocate(1), Some(a));
    assert_eq!(assignments.lookup(0), Some(b));
    assert!(assignments.release(2).is_none());
    assert!(assignments.lookup(2).is_none());
}
