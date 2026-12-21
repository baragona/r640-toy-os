#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Per-VM right namespaces: handles holding monitor-written rights (signals, pages, RPC endpoints, namespaces) and device/bank grants.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub(crate) struct VmId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub(crate) struct VcpuId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub(crate) struct EndpointIndex(pub usize);

// Guest handles name entries in the calling VM's namespace. Object references
// in entries are written by the monitor and never decoded from guest arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GrantRight {
    Signal(VmId),
    Retire(VmId),
    Namespace(VmId),
    Page { vm: VmId, index: usize },
    RpcEndpoint(EndpointIndex),
    Reply { endpoint_index: EndpointIndex, vcpu: VcpuId },
    Schedule { vm: VmId, vcpus: usize, cpu_mask: usize },
    Wait,
    DeviceGrant { vm: VmId },
    PagePool(usize),
    Device,
}

#[derive(Clone, Copy)]
pub(crate) struct RightTable<const N: usize>([Option<GrantRight>; N]);

impl<const N: usize> RightTable<N> {
    pub(crate) const fn new() -> Self {
        Self([None; N])
    }

    pub(crate) fn install(&mut self, handle: usize, right: GrantRight) -> Option<()> {
        let entry = self.0.get_mut(handle)?;
        if entry.is_some() {
            return None;
        }
        *entry = Some(right);
        Some(())
    }

    pub(super) fn remove(&mut self, entry: usize, expected: GrantRight) -> Option<()> {
        let entry = self.0.get_mut(entry)?;
        if *entry != Some(expected) { return None; }
        *entry = None;
        Some(())
    }

    // A reply refers to a queue by index. Remove every alias before its
    // target can lose its backing, preserving the endpoint for a new binding.
    pub(crate) fn revoke_replies_to(&mut self, queues: core::ops::Range<usize>) {
        for entry in &mut self.0 {
            if matches!(entry, Some(GrantRight::Reply { vcpu, .. }) if queues.contains(&vcpu.0)) {
                *entry = None;
            }
        }
    }

    // A manager keeps the authority to configure future occupants. Guests
    // must lose every delegated control handle to the previous occupant.
    pub(crate) fn revoke_control_of(&mut self, target: VmId) {
        for entry in &mut self.0 {
            if matches!(entry, Some(GrantRight::Signal(vm) | GrantRight::Retire(vm)) if *vm == target) {
                *entry = None;
            }
        }
    }

    pub(crate) fn free_page_pool(&self) -> Option<u32> {
        let entry = self.0.iter().position(|entry| matches!(entry, Some(GrantRight::PagePool(_))))?;
        u32::try_from(entry).ok()
    }

    pub(crate) fn endpoint_handles(&self, endpoint_index: EndpointIndex) -> (u32, u32) {
        let handle = |predicate: &dyn Fn(&Option<GrantRight>) -> bool|
            self.0.iter().position(predicate).and_then(|entry| u32::try_from(entry).ok()).unwrap_or(u32::MAX);
        (handle(&|entry| *entry == Some(GrantRight::RpcEndpoint(endpoint_index))),
         handle(&|entry| matches!(entry, Some(GrantRight::Reply { endpoint_index: id, .. }) if *id == endpoint_index)))
    }

    fn handle(&self, right: GrantRight) -> Option<u32> {
        let entry = self.0.iter().position(|entry| *entry == Some(right))?;
        u32::try_from(entry).ok()
    }

    pub(crate) fn control_handles(&self, schedule: u64) -> (u32, u32) {
        let Some(GrantRight::Schedule { vm, .. }) = self.get(schedule) else {
            return (u32::MAX, u32::MAX);
        };
        (self.handle(GrantRight::Signal(vm)).unwrap_or(u32::MAX),
         self.handle(GrantRight::Retire(vm)).unwrap_or(u32::MAX))
    }

    pub(crate) fn namespace_for_schedule(&self, schedule: u64) -> Option<u32> {
        let GrantRight::Schedule { vm, .. } = self.get(schedule)? else { return None };
        self.handle(GrantRight::Namespace(vm))
    }

    pub(crate) fn device_grant(&self, namespace: u64) -> Option<u32> {
        let GrantRight::Namespace(vm) = self.get(namespace)? else { return None };
        self.handle(GrantRight::DeviceGrant { vm })
    }

    pub(crate) fn contains(&self, right: GrantRight) -> bool { self.0.contains(&Some(right)) }

    pub(crate) fn get(&self, handle: u64) -> Option<GrantRight> {
        *self.0.get(usize::try_from(handle).ok()?)?
    }
}

#[test]
fn retiring_vm_revokes_guest_control_aliases_but_preserves_manager_authority() {
    let mut manager = RightTable::<5>::new();
    let mut guest = RightTable::<5>::new();
    manager.install(0, GrantRight::Namespace(VmId(1))).unwrap();
    let target = VmId(3);
    for (i, right) in [GrantRight::Signal(target), GrantRight::Retire(target),
                       GrantRight::Signal(VmId(2)), GrantRight::Wait].into_iter().enumerate() {
        manager.install(i + 1, right).unwrap();
        let transfer = RightTransfer::resolve(&manager, 0, ((i + 1) * 256 + i) as u32).unwrap();
        assert_eq!(transfer.control_target() == Some(target), i < 2);
        transfer.grant(&mut guest).unwrap();
    }
    guest.install(4, GrantRight::Retire(target)).unwrap();
    guest.revoke_control_of(target);
    for handle in [0, 1, 4] { assert_eq!(guest.get(handle), None); }
    assert_eq!(guest.get(2), Some(GrantRight::Signal(VmId(2))));
    assert_eq!(guest.get(3), Some(GrantRight::Wait));
    assert_eq!(manager.get(1), Some(GrantRight::Signal(target)));
    assert_eq!(manager.get(2), Some(GrantRight::Retire(target)));
}

#[test]
fn retiring_queues_release_only_their_reply_bindings() {
    let mut table = RightTable::<6>::new();
    let endpoint = EndpointIndex(1);
    let reply = |id| GrantRight::Reply { endpoint_index: endpoint, vcpu: VcpuId(id) };
    table.install(0, GrantRight::RpcEndpoint(endpoint)).unwrap();
    for (handle, id) in [3, 4, 5, 4, 6].into_iter().enumerate() {
        table.install(handle + 1, reply(id)).unwrap();
    }
    for _ in 0..2 {
        table.revoke_replies_to(4..6);
    }
    assert_eq!(table.get(0), Some(GrantRight::RpcEndpoint(endpoint)));
    assert_eq!(table.get(1), Some(reply(3)));
    assert_eq!(table.get(5), Some(reply(6)));
    for handle in 2..=4 {
        table.install(handle, reply(7)).unwrap();
    }
}

// Move the one-shot assignment authority into the DMA owner's driver handle.
pub(crate) fn assign_device<const S: usize, const D: usize>(
    issuer: &mut RightTable<S>, namespace: u64, source: usize, vm: VmId, dest: &mut RightTable<D>,
) -> Option<()> {
    let grant = GrantRight::DeviceGrant { vm };
    if issuer.get(namespace) != Some(GrantRight::Namespace(vm)) || issuer.get(source as u64) != Some(grant) {
        return None;
    }
    dest.install(0, GrantRight::Device)?;
    issuer.remove(source, grant)
}

// Preserve the original handle through launch so stop can return the bank
// after the scheduler clears every VMCS and scrubs the backing.
#[derive(Clone, Copy)]
#[must_use]
pub(crate) struct PagePoolReservation { pub page_pool_index: usize, handle: usize, pub heap: super::guest_memory::HeapBudget }
impl PagePoolReservation {
    pub(crate) fn reserve<const N: usize>(reservation: &mut Option<Self>, issuer: &mut RightTable<N>, handle: usize) -> Option<()> {
        if reservation.is_some() { return None; }
        let right @ GrantRight::PagePool(page_pool_index) = issuer.get(handle as u64)? else { return None };
        issuer.remove(handle, right)?;
        *reservation = Some(Self { page_pool_index, handle, heap: super::guest_memory::HeapBudget::FULL });
        Some(())
    }
    pub(crate) fn cancel<const N: usize>(reservation: &mut Option<Self>, issuer: &mut RightTable<N>, handle: usize) -> Option<()> {
        let current = reservation.as_ref()?;
        if current.handle != handle { return None; }
        issuer.install(handle, GrantRight::PagePool(current.page_pool_index))?;
        *reservation = None;
        Some(())
    }
}
// A caller must hold both the destination namespace and the exact right.
#[must_use]
pub(crate) struct RightTransfer { pub vm: VmId, reservation: usize, right: GrantRight }
impl RightTransfer {
    pub(crate) fn resolve<const N: usize>(caller: &RightTable<N>, namespace: u64, operand: u32) -> Option<Self> {
        let GrantRight::Namespace(vm) = caller.get(namespace)? else { return None };
        let right = caller.get(u64::from(operand >> 8))?;
        match right {
            GrantRight::Page { vm: owner, .. } if owner == vm => (),
            GrantRight::Wait | GrantRight::Retire(_) | GrantRight::Signal(_) | GrantRight::Reply { .. } => (),
            GrantRight::Namespace(_) | GrantRight::Page { .. }
                | GrantRight::RpcEndpoint(_) | GrantRight::Schedule { .. }
                | GrantRight::DeviceGrant { .. } | GrantRight::PagePool(_)
                | GrantRight::Device => return None,
        }
        Some(Self { vm, reservation: (operand & 255) as usize, right })
    }
    pub(crate) fn control_target(&self) -> Option<VmId> {
        match self.right {
            GrantRight::Signal(vm) | GrantRight::Retire(vm) => Some(vm),
            GrantRight::Namespace(_) | GrantRight::Page { .. }
                | GrantRight::RpcEndpoint(_) | GrantRight::Reply { .. }
                | GrantRight::Schedule { .. } | GrantRight::Wait
                | GrantRight::DeviceGrant { .. } | GrantRight::PagePool(_)
                | GrantRight::Device => None,
        }
    }
    pub(crate) fn is_page(&self) -> bool { matches!(self.right, GrantRight::Page { .. }) }
    pub(crate) fn grant<const N: usize>(&self, dest: &mut RightTable<N>) -> Option<()> {
        dest.install(self.reservation, self.right)
    }
    pub(crate) fn revoke<const N: usize>(&self, dest: &mut RightTable<N>, unmap: impl FnOnce(usize) -> Option<()>) -> Option<()> {
        let mut next = *dest;
        next.remove(self.reservation, self.right)?;
        if let GrantRight::Page { index, .. } = self.right {
            if !next.0.contains(&Some(self.right)) { unmap(index)?; }
        }
        *dest = next;
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn control_discovery_returns_only_live_rights_for_the_scheduled_vm() {
        let mut right_table = RightTable::<16>::new();
        right_table.install(2, GrantRight::Schedule { vm: VmId(3), vcpus: 1, cpu_mask: 1 }).unwrap();
        right_table.install(8, GrantRight::Retire(VmId(4))).unwrap();
        right_table.install(9, GrantRight::Signal(VmId(3))).unwrap();
        assert_eq!(right_table.control_handles(2), (9, u32::MAX));
        assert_eq!(right_table.control_handles(9), (u32::MAX, u32::MAX));
        right_table.install(12, GrantRight::Retire(VmId(3))).unwrap();
        right_table.remove(9, GrantRight::Signal(VmId(3))).unwrap();
        assert_eq!(right_table.control_handles(2), (u32::MAX, 12));
    }

    #[test]
    fn discovering_a_namespace_requires_both_rights_for_the_same_vm() {
        let mut right_table = RightTable::<12>::new();
        right_table.install(3, GrantRight::Schedule { vm: VmId(1), vcpus: 2, cpu_mask: 3 }).unwrap();
        right_table.install(4, GrantRight::Namespace(VmId(3))).unwrap();
        assert_eq!(right_table.namespace_for_schedule(3), None);
        right_table.install(11, GrantRight::Namespace(VmId(1))).unwrap();
        assert_eq!(right_table.namespace_for_schedule(3), Some(11));
        assert_eq!(right_table.namespace_for_schedule(11), None);
    }
    #[test]
    fn discover_endpoint_index_and_bound_reply_in_sparse_entries() {
        let mut right_table = RightTable::<12>::new();
        right_table.install(9, GrantRight::RpcEndpoint(EndpointIndex(2))).unwrap();
        right_table.install(1, GrantRight::Reply { endpoint_index: EndpointIndex(1), vcpu: VcpuId(2) }).unwrap();
        assert_eq!(right_table.endpoint_handles(EndpointIndex(2)), (9, u32::MAX));
        let bound = GrantRight::Reply { endpoint_index: EndpointIndex(2), vcpu: VcpuId(4) };
        right_table.install(6, bound).unwrap();
        assert_eq!(right_table.endpoint_handles(EndpointIndex(2)), (9, 6));
        right_table.remove(6, bound).unwrap();
        assert_eq!(right_table.endpoint_handles(EndpointIndex(2)), (9, u32::MAX));
        assert_eq!(right_table.endpoint_handles(EndpointIndex(usize::MAX)), (u32::MAX, u32::MAX));
    }
    #[test]
    fn bank_discovery_follows_live_handles_in_a_sparse_namespace() {
        let mut issuer = RightTable::<9>::new();
        issuer.install(1, GrantRight::Namespace(VmId(0))).unwrap();
        issuer.install(5, GrantRight::PagePool(1)).unwrap();
        issuer.install(8, GrantRight::PagePool(0)).unwrap();
        let (mut first, mut second) = (None, None);
        assert_eq!(issuer.free_page_pool(), Some(5));
        PagePoolReservation::reserve(&mut first, &mut issuer, 5).unwrap();
        assert_eq!(issuer.free_page_pool(), Some(8));
        PagePoolReservation::reserve(&mut second, &mut issuer, 8).unwrap();
        assert_eq!(issuer.free_page_pool(), None);
        PagePoolReservation::cancel(&mut first, &mut issuer, 5).unwrap();
        assert_eq!(issuer.free_page_pool(), Some(5));
    }
    #[test]
    fn cancelling_a_bank_discards_its_heap_budget_only_on_success() {
        use super::super::guest_memory::HeapBudget;
        let mut issuer = RightTable::<2>::new();
        issuer.install(1, GrantRight::PagePool(0)).unwrap();
        let mut reservation = None;
        PagePoolReservation::reserve(&mut reservation, &mut issuer, 1).unwrap();
        let small = HeapBudget::pages(1).unwrap();
        reservation.as_mut().unwrap().heap = small;
        assert!(PagePoolReservation::cancel(&mut reservation, &mut issuer, 0).is_none());
        assert_eq!(reservation.unwrap().heap, small);
        PagePoolReservation::cancel(&mut reservation, &mut issuer, 1).unwrap();
        PagePoolReservation::reserve(&mut reservation, &mut issuer, 1).unwrap();
        assert_eq!(reservation.unwrap().heap, HeapBudget::FULL);
    }
    #[test]
    fn device_assignment_is_bound_to_the_dma_owner_and_consumed_on_success() {
        let mut issuer = RightTable::<3>::new();
        issuer.install(0, GrantRight::Namespace(VmId(0))).unwrap();
        issuer.install(1, GrantRight::Namespace(VmId(1))).unwrap();
        issuer.install(2, GrantRight::DeviceGrant { vm: VmId(1) }).unwrap();
        assert_eq!(issuer.device_grant(0), None);
        assert_eq!(issuer.device_grant(2), None);
        assert_eq!(issuer.device_grant(1), Some(2));
        let mut dest = RightTable::<1>::new();
        assert!(assign_device(&mut issuer, 0, 2, VmId(0), &mut dest).is_none());
        assert!(assign_device(&mut issuer, 0, 2, VmId(1), &mut dest).is_none());
        dest.install(0, GrantRight::Wait).unwrap();
        assert!(assign_device(&mut issuer, 1, 2, VmId(1), &mut dest).is_none());
        dest.remove(0, GrantRight::Wait).unwrap();
        assign_device(&mut issuer, 1, 2, VmId(1), &mut dest).unwrap();
        assert_eq!(dest.get(0), Some(GrantRight::Device));
        assert_eq!(issuer.get(2), None);
        assert_eq!(issuer.device_grant(1), None);
    }
    #[test]
    fn all_transitions_of_a_three_entry_two_frame_namespace_match_the_model() {
        // Every slot is empty or names one of two frames. Enumerating all 27
        // states also covers every successor, regardless of operation history.
        let mut issuer = RightTable::<3>::new();
        issuer.install(0, GrantRight::Namespace(VmId(0))).unwrap();
        let page = |index| GrantRight::Page { vm: VmId(0), index };
        for frame in 0..2 { issuer.install(frame + 1, page(frame)).unwrap(); }
        for state in 0..27usize {
            let model: [usize; 3] = core::array::from_fn(|i| state / 3usize.pow(i as u32) % 3);
            let mut initial = RightTable::<3>::new();
            for (handle_index, &value) in model.iter().enumerate() {
                if value != 0 { initial.install(handle_index, page(value - 1)).unwrap(); }
            }
            for frame in 0..2 {
                let value = frame + 1;
                for handle_index in 0..3 {
                    let transfer = RightTransfer::resolve(&issuer, 0, ((value << 8) | handle_index) as u32).unwrap();
                    for (grant, unmap_ok) in [(true, true), (false, true), (false, false)] {
                        let mut actual = initial;
                        let mut unmapped = Vec::new();
                        let result = if grant {
                            transfer.grant(&mut actual)
                        } else {
                            transfer.revoke(&mut actual, |index| {
                                unmapped.push(index);
                                unmap_ok.then_some(())
                            })
                        };
                        let last = !grant && model[handle_index] == value
                            && model.iter().filter(|&&v| v == value).count() == 1;
                        let accepted = if grant { model[handle_index] == 0 }
                            else { model[handle_index] == value && (!last || unmap_ok) };
                        assert_eq!(result.is_some(), accepted);
                        assert_eq!(unmapped.as_slice(), if last { core::slice::from_ref(&frame) } else { &[] });
                        for (i, &old) in model.iter().enumerate() {
                            let expected = if i == handle_index && accepted {
                                if grant { value } else { 0 }
                            } else { old };
                            assert_eq!(actual.get(i as u64), expected.checked_sub(1).map(page));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_reply_grant_preserves_the_endpoint_index_and_vcpu_selected_by_the_issuer() {
        let mut issuer = RightTable::<3>::new();
        let mut receiver = RightTable::<4>::new();
        issuer.install(0, GrantRight::Namespace(VmId(1))).unwrap();
        issuer.install(1, GrantRight::Reply { endpoint_index: EndpointIndex(3), vcpu: VcpuId(5) }).unwrap();
        let transfer = RightTransfer::resolve(&issuer, 0, 0x102).unwrap();
        transfer.grant(&mut receiver).unwrap();
        assert_eq!(receiver.get(2), Some(GrantRight::Reply { endpoint_index: EndpointIndex(3), vcpu: VcpuId(5) }));
        assert!(RightTransfer::resolve(&issuer, 0, 0x202).is_none());
        transfer.revoke(&mut receiver, |_| unreachable!()).unwrap();
        assert_eq!(receiver.get(2), None);
    }
    #[test]
    fn grants_require_both_handles_and_revocation_matches_the_installed_right() {
        let mut root = RightTable::<4>::new();
        root.install(0, GrantRight::Namespace(VmId(2))).unwrap();
        root.install(1, GrantRight::Signal(VmId(3))).unwrap();
        root.install(2, GrantRight::Device).unwrap();
        root.install(3, GrantRight::Wait).unwrap();
        let mut dest = RightTable::<2>::new();
        let grant = RightTransfer::resolve(&root, 0, 0x101).unwrap();
        assert_eq!(grant.vm, VmId(2));
        assert!(RightTransfer::resolve(&root, 1, 0x101).is_none());
        assert!(RightTransfer::resolve(&root, 0, 0x201).is_none());
        assert!(RightTransfer::resolve(&root, 0, 0x1000101).is_none());
        assert_eq!(grant.grant(&mut dest), Some(()));
        assert_eq!(grant.grant(&mut dest), None);
        assert_eq!(RightTransfer::resolve(&root, 0, 0x301).unwrap().revoke(&mut dest, |_| unreachable!()), None);
        assert_eq!(dest.get(1), Some(GrantRight::Signal(VmId(3))));
        assert_eq!(grant.revoke(&mut dest, |_| unreachable!()), Some(()));
        assert_eq!(dest.get(1), None);
    }
    #[test]
    fn handles_resolve_only_in_the_callers_namespace() {
        let mut sender = RightTable::<2>::new();
        let mut receiver = RightTable::<2>::new();
        sender.install(0, GrantRight::Signal(VmId(3))).unwrap();
        receiver.install(0, GrantRight::Wait).unwrap();
        assert_eq!(sender.get(0), Some(GrantRight::Signal(VmId(3))));
        assert_eq!(receiver.get(0), Some(GrantRight::Wait));
        assert_eq!(sender.install(0, GrantRight::Device), None);
        assert_eq!(sender.get(0), Some(GrantRight::Signal(VmId(3))));
        for handle in [1, 2, 1 << 32, u64::MAX] {
            assert_eq!(sender.get(handle), None);
        }
    }
}


use core::sync::atomic::{AtomicUsize, Ordering::{Acquire, AcqRel, Relaxed, Release}};

/// Zero represents an unattached VM. The stored owner is the leader VM,
/// independent of the token presented by the resource manager.
pub(super) struct ContainerMembership(AtomicUsize);

impl ContainerMembership {
    pub(crate) const fn empty() -> Self { Self(AtomicUsize::new(0)) }

    pub(crate) fn owner(&self) -> Option<VmId> {
        self.0.load(Acquire).checked_sub(1).map(VmId)
    }

    pub(crate) fn claim(&self, leader: VmId, stopping: bool, created: bool) -> Option<()> {
        if stopping || created { return None; }
        self.0.compare_exchange(0, leader.0.checked_add(1)?, AcqRel, Relaxed).ok().map(|_| ())
    }
}

#[test]
fn container_membership_rejects_duplicate_late_and_stopped_claims() {
    let membership = ContainerMembership::empty();
    assert_eq!(membership.owner(), None);
    assert_eq!(membership.claim(VmId(usize::MAX), false, false), None);
    assert_eq!(membership.claim(VmId(2), true, false), None);
    assert_eq!(membership.claim(VmId(2), false, true), None);
    assert_eq!(membership.claim(VmId(2), false, false), Some(()));
    for owner in [2, 3] {
        assert_eq!(membership.claim(VmId(owner), false, false), None);
    }
    assert_eq!(membership.owner(), Some(VmId(2)));
}

pub(super) use super::resource_manager_calls::{ContainerGrants, ContainerId};

// Container tokens never enter guest right spaces. Only the manager
// can issue these calls. Stopping invalidates the token for new work.
// Only identities with outstanding queue or service bindings stay sealed.
pub(super) struct ContainerTable<const N: usize> {
    leaders: [ContainerState; N],
    next: u32,
}

#[derive(Clone, Copy, PartialEq)]
enum ContainerState {
    Free,
    Active(ContainerId, ContainerGrants),
    Stopping(ContainerId),
    Retired,
}

impl<const N: usize> ContainerTable<N> {
    pub(crate) const fn new() -> Self {
        Self { leaders: [ContainerState::Free; N], next: 1 }
    }

    #[cfg(test)]
    fn create(&mut self, leader: VmId, membership: &ContainerMembership) -> Option<ContainerId> {
        self.create_with_grants(leader, membership, ContainerGrants::default())
    }

    pub(crate) fn create_with_grants(&mut self, leader: VmId, membership: &ContainerMembership,
        grants: ContainerGrants) -> Option<ContainerId> {
        let state_entry = self.leaders.get_mut(leader.0)?;
        if *state_entry != ContainerState::Free || self.next > super::resource_manager_calls::CONTAINER_TOKEN {
            return None;
        }
        membership.claim(leader, false, false)?;
        let token = ContainerId::from_token(self.next)?;
        self.next += 1;
        *state_entry = ContainerState::Active(token, grants);
        Some(token)
    }

    pub(crate) fn managed_exec_owner(&self, token: ContainerId) -> Option<VmId> {
        let (owner, grants) = self.lookup(token)?;
        grants.managed_exec.then_some(owner)
    }

    #[cfg(test)]
    pub fn active(&self, token: ContainerId) -> Option<VmId> {
        self.lookup(token).map(|(owner, _)| owner)
    }

    pub(crate) fn lookup(&self, token: ContainerId) -> Option<(VmId, ContainerGrants)> {
        self.leaders.iter().enumerate().find_map(|(vm, state)| match *state {
            ContainerState::Active(id, grants) if id == token => Some((VmId(vm), grants)),
            ContainerState::Free | ContainerState::Active(..)
                | ContainerState::Stopping(_) | ContainerState::Retired => None,
        })
    }

    pub(crate) fn sealed(&self, leader: VmId) -> bool {
        !matches!(self.leaders.get(leader.0), Some(ContainerState::Active(..)))
    }

    pub(crate) fn stop(&mut self, token: ContainerId, busy: impl FnOnce(VmId) -> bool) -> Option<VmId> {
        let i = self.leaders.iter().position(|s| matches!(*s,
            ContainerState::Active(t, _) | ContainerState::Stopping(t) if token == t))?;
        if busy(VmId(i)) { return None; }
        self.leaders[i] = ContainerState::Stopping(token);
        Some(VmId(i))
    }

    // Called under the manager lock after every member has quiesced and
    // its right space was cleared. Only unbound banks are refundable.
    pub(crate) fn finish_stop<const H: usize>(&mut self, leader: VmId,
        owners: &[ContainerMembership; N], banks: &mut [Option<PagePoolReservation>; N],
        issuer: &mut RightTable<H>, created: impl Fn(VmId) -> bool) -> Option<()> {
        let state_entry @ ContainerState::Stopping(_) = self.leaders.get_mut(leader.0)? else { return None; };
        let owner = Some(leader);
        if owners[leader.0].owner() != owner { return None; }
        let mut pinned = false;
        for (vm, page_pool_index) in banks.iter_mut().enumerate() {
            if owners[vm].owner() != owner { continue; }
            pinned |= created(VmId(vm));
            if let Some(reservation) = *page_pool_index {
                PagePoolReservation::cancel(page_pool_index, issuer, reservation.handle)?;
            }
        }
        if pinned {
            // Queue ids and IPC endpoints stay sealed even after backing is returned.
            *state_entry = ContainerState::Retired;
        } else {
            for member in owners {
                if member.owner() == owner { member.0.store(0, Release); }
            }
            *state_entry = ContainerState::Free;
        }
        Some(())
    }
}

#[test]
fn cancelling_before_launch_returns_only_the_groups_reservations() {
    let mut containers = ContainerTable::<3>::new();
    let owners = [const { ContainerMembership::empty() }; 3];
    owners[0].claim(VmId(1), false, false).unwrap();
    owners[2].claim(VmId(2), false, false).unwrap();
    let mut banks = [None; 3];
    let mut issuer = RightTable::<3>::new();
    for (i, page_pool_index) in banks.iter_mut().enumerate() {
        issuer.install(i, GrantRight::PagePool(i)).unwrap();
        PagePoolReservation::reserve(page_pool_index, &mut issuer, i).unwrap();
    }
    let grants = ContainerGrants { attach_fork_vm: true, managed_exec: true };
    let token = containers.create_with_grants(VmId(1), &owners[1], grants).unwrap();
    assert_eq!(containers.lookup(token), Some((VmId(1), grants)));
    assert_eq!(containers.managed_exec_owner(token), Some(VmId(1)));
    assert!(containers.finish_stop(VmId(1), &owners, &mut banks, &mut issuer, |_| false).is_none());
    assert_eq!(containers.stop(token, |_| false), Some(VmId(1)));
    assert_eq!(containers.managed_exec_owner(token), None);
    containers.finish_stop(VmId(1), &owners, &mut banks, &mut issuer, |_| false).unwrap();
    for i in 0..2 {
        assert_eq!(owners[i].owner(), None);
        assert_eq!(issuer.get(i as u64), Some(GrantRight::PagePool(i)));
        assert!(banks[i].is_none());
    }
    assert_eq!(owners[2].owner(), Some(VmId(2)));
    assert!(banks[2].is_some());
    assert_eq!(issuer.get(2), None);
    let fresh = containers.create(VmId(1), &owners[1]).unwrap();
    assert_ne!(fresh, token);
    assert_eq!(containers.lookup(token), None);
    assert_eq!(containers.lookup(fresh), Some((VmId(1), ContainerGrants::default())));
    assert_eq!(containers.stop(token, |_| false), None);
    assert_eq!(containers.active(fresh), Some(VmId(1)));
    assert_eq!(containers.managed_exec_owner(fresh), None);
}

#[test]
fn container_tokens_are_independent_of_vm_numbers_and_grant_entries() {
    let mut table = ContainerTable::<300>::new();
    assert_eq!(table.create(VmId(300), &ContainerMembership::empty()), None);
    let owners = [const { ContainerMembership::empty() }; 300];
    let tokens: [ContainerId; 300] = core::array::from_fn(|i| table.create(VmId(299 - i), &owners[299 - i]).unwrap());
    for (index, token) in tokens.into_iter().enumerate() {
        let i = 299 - index;
        assert_eq!(table.active(token), Some(VmId(i)));
        assert_eq!(table.create(VmId(i), &owners[i]), None);
        assert_eq!(table.stop(token, |_| true), None);
        assert!(!table.sealed(VmId(i)));
        assert_eq!(table.stop(token, |_| false), Some(VmId(i)));
        assert_eq!(table.active(token), None);
        assert!(table.sealed(VmId(i)));
        assert_eq!(table.stop(token, |_| false), Some(VmId(i)));
        table.finish_stop(VmId(i), &owners, &mut [None; 300], &mut RightTable::<1>::new(), |_| true).unwrap();
        assert_eq!(table.stop(token, |_| false), None);
        assert_eq!(table.create(VmId(i), &owners[i]), None);
        assert_eq!(table.active(ContainerId::from_token(1).unwrap()), None);
    }
    assert!(table.next > 256);
    assert_eq!(ContainerId::from_token(0).and_then(|id| table.active(id)), None);
}

#[test]
fn exhausted_container_tokens_never_wrap() {
    let mut table = ContainerTable::<2>::new();
    table.next = super::resource_manager_calls::CONTAINER_TOKEN;
    let last = table.create(VmId(0), &ContainerMembership::empty()).unwrap();
    assert_eq!(table.create(VmId(1), &ContainerMembership::empty()), None);
    assert_eq!(table.active(last), Some(VmId(0)));
}

#[test]
fn released_private_members_reuse_the_same_namespaces_with_fresh_tokens() {
    let mut table = ContainerTable::<2>::new();
    let owners = [const { ContainerMembership::empty() }; 2];
    let mut prior = None;
    for _ in 0..1024 {
        let token = table.create(VmId(0), &owners[0]).unwrap();
        owners[1].claim(VmId(0), false, false).unwrap();
        if let Some(old) = prior {
            assert_eq!(table.stop(old, |_| false), None);
        }
        assert_eq!(table.active(token), Some(VmId(0)));
        assert_eq!(table.stop(token, |_| false), Some(VmId(0)));
        table.finish_stop(VmId(0), &owners, &mut [None; 2], &mut RightTable::<1>::new(), |_| false).unwrap();
        assert!(owners.iter().all(|member| member.owner().is_none()));
        prior = Some(token);
    }
}
