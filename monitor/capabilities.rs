#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Per-VM capability namespaces: handles holding monitor-written rights (signals, pages, RPC endpoints, namespaces) and device/bank grants.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct VmId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct VcpuId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct EndpointIndex(pub usize);

// Guest handles name entries in the calling VM's namespace. Object references
// in entries are written by the monitor and never decoded from guest arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityRight {
    Signal(VmId),
    Retire(VmId),
    Namespace(VmId),
    Page { vm: VmId, index: usize },
    RpcEndpoint(EndpointIndex),
    Reply { endpoint_index: EndpointIndex, vcpu: VcpuId },
    Schedule { vm: VmId, vcpus: usize, cores: u32 },
    Wait,
    DeviceGrant { vm: VmId },
    MemoryBank(usize),
    Device,
}

#[derive(Clone, Copy)]
pub struct CapabilityTable<const N: usize>([Option<CapabilityRight>; N]);

impl<const N: usize> CapabilityTable<N> {
    pub const fn new() -> Self {
        Self([None; N])
    }

    pub fn install(&mut self, handle: usize, right: CapabilityRight) -> Option<()> {
        let entry = self.0.get_mut(handle)?;
        if entry.is_some() {
            return None;
        }
        *entry = Some(right);
        Some(())
    }

    pub(super) fn remove(&mut self, entry: usize, expected: CapabilityRight) -> Option<()> {
        let entry = self.0.get_mut(entry)?;
        if *entry != Some(expected) { return None; }
        *entry = None;
        Some(())
    }

    pub fn free_bank(&self) -> Option<u32> {
        let entry = self.0.iter().position(|entry| matches!(entry, Some(CapabilityRight::MemoryBank(_))))?;
        u32::try_from(entry).ok()
    }

    pub fn endpoint_handles(&self, endpoint_index: EndpointIndex) -> (u32, u32) {
        let handle = |predicate: &dyn Fn(&Option<CapabilityRight>) -> bool|
            self.0.iter().position(predicate).and_then(|entry| u32::try_from(entry).ok()).unwrap_or(u32::MAX);
        (handle(&|entry| *entry == Some(CapabilityRight::RpcEndpoint(endpoint_index))),
         handle(&|entry| matches!(entry, Some(CapabilityRight::Reply { endpoint_index: id, .. }) if *id == endpoint_index)))
    }

    fn handle(&self, right: CapabilityRight) -> Option<u32> {
        let entry = self.0.iter().position(|entry| *entry == Some(right))?;
        u32::try_from(entry).ok()
    }

    pub fn control_handles(&self, schedule: u64) -> (u32, u32) {
        let Some(CapabilityRight::Schedule { vm, .. }) = self.get(schedule) else {
            return (u32::MAX, u32::MAX);
        };
        (self.handle(CapabilityRight::Signal(vm)).unwrap_or(u32::MAX),
         self.handle(CapabilityRight::Retire(vm)).unwrap_or(u32::MAX))
    }

    pub fn namespace_for_schedule(&self, schedule: u64) -> Option<u32> {
        let CapabilityRight::Schedule { vm, .. } = self.get(schedule)? else { return None };
        self.handle(CapabilityRight::Namespace(vm))
    }

    pub fn device_grant(&self, namespace: u64) -> Option<u32> {
        let CapabilityRight::Namespace(vm) = self.get(namespace)? else { return None };
        self.handle(CapabilityRight::DeviceGrant { vm })
    }

    pub fn contains(&self, right: CapabilityRight) -> bool { self.0.contains(&Some(right)) }

    pub fn get(&self, handle: u64) -> Option<CapabilityRight> {
        *self.0.get(usize::try_from(handle).ok()?)?
    }
}

// Move the one-shot assignment authority into the DMA owner's driver handle.
pub fn assign_device<const S: usize, const D: usize>(
    issuer: &mut CapabilityTable<S>, namespace: u64, source: usize, vm: VmId, dest: &mut CapabilityTable<D>,
) -> Option<()> {
    let grant = CapabilityRight::DeviceGrant { vm };
    if issuer.get(namespace) != Some(CapabilityRight::Namespace(vm)) || issuer.get(source as u64) != Some(grant) {
        return None;
    }
    dest.install(0, CapabilityRight::Device)?;
    issuer.remove(source, grant)
}

// Preserve the original handle through launch so stop can return the bank
// after the scheduler clears every VMCS and scrubs the backing.
#[derive(Clone, Copy)]
pub struct MemoryBankReservation { pub memory_bank_index: usize, handle: usize, pub heap: super::guest_memory::HeapBudget }
impl MemoryBankReservation {
    pub fn reserve<const N: usize>(reservation: &mut Option<Self>, issuer: &mut CapabilityTable<N>, handle: usize) -> Option<()> {
        if reservation.is_some() { return None; }
        let right @ CapabilityRight::MemoryBank(memory_bank_index) = issuer.get(handle as u64)? else { return None };
        issuer.remove(handle, right)?;
        *reservation = Some(Self { memory_bank_index, handle, heap: super::guest_memory::HeapBudget::FULL });
        Some(())
    }
    pub fn cancel<const N: usize>(reservation: &mut Option<Self>, issuer: &mut CapabilityTable<N>, handle: usize) -> Option<()> {
        let current = reservation.as_ref()?;
        if current.handle != handle { return None; }
        issuer.install(handle, CapabilityRight::MemoryBank(current.memory_bank_index))?;
        *reservation = None;
        Some(())
    }
}
// A caller must hold both the destination namespace and the exact right.
pub struct CapabilityTransfer { pub vm: VmId, reservation: usize, right: CapabilityRight }
impl CapabilityTransfer {
    pub fn resolve<const N: usize>(caller: &CapabilityTable<N>, namespace: u64, operand: u32) -> Option<Self> {
        let CapabilityRight::Namespace(vm) = caller.get(namespace)? else { return None };
        let right = caller.get(u64::from(operand >> 8))?;
        match right {
            CapabilityRight::Page { vm: owner, .. } if owner == vm => (),
            CapabilityRight::Wait | CapabilityRight::Retire(_) | CapabilityRight::Signal(_) | CapabilityRight::Reply { .. } => (),
            _ => return None,
        }
        Some(Self { vm, reservation: (operand & 255) as usize, right })
    }
    pub fn is_page(&self) -> bool { matches!(self.right, CapabilityRight::Page { .. }) }
    pub fn grant<const N: usize>(&self, dest: &mut CapabilityTable<N>) -> Option<()> {
        dest.install(self.reservation, self.right)
    }
    pub fn revoke<const N: usize>(&self, dest: &mut CapabilityTable<N>, unmap: impl FnOnce(usize) -> Option<()>) -> Option<()> {
        let mut next = *dest;
        next.remove(self.reservation, self.right)?;
        if let CapabilityRight::Page { index, .. } = self.right {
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
        let mut caps = CapabilityTable::<16>::new();
        caps.install(2, CapabilityRight::Schedule { vm: VmId(3), vcpus: 1, cores: 1 }).unwrap();
        caps.install(8, CapabilityRight::Retire(VmId(4))).unwrap();
        caps.install(9, CapabilityRight::Signal(VmId(3))).unwrap();
        assert_eq!(caps.control_handles(2), (9, u32::MAX));
        assert_eq!(caps.control_handles(9), (u32::MAX, u32::MAX));
        caps.install(12, CapabilityRight::Retire(VmId(3))).unwrap();
        caps.remove(9, CapabilityRight::Signal(VmId(3))).unwrap();
        assert_eq!(caps.control_handles(2), (u32::MAX, 12));
    }

    #[test]
    fn discovering_a_namespace_requires_both_rights_for_the_same_vm() {
        let mut caps = CapabilityTable::<12>::new();
        caps.install(3, CapabilityRight::Schedule { vm: VmId(1), vcpus: 2, cores: 3 }).unwrap();
        caps.install(4, CapabilityRight::Namespace(VmId(3))).unwrap();
        assert_eq!(caps.namespace_for_schedule(3), None);
        caps.install(11, CapabilityRight::Namespace(VmId(1))).unwrap();
        assert_eq!(caps.namespace_for_schedule(3), Some(11));
        assert_eq!(caps.namespace_for_schedule(11), None);
    }
    #[test]
    fn discover_endpoint_index_and_bound_reply_in_sparse_entries() {
        let mut caps = CapabilityTable::<12>::new();
        caps.install(9, CapabilityRight::RpcEndpoint(EndpointIndex(2))).unwrap();
        caps.install(1, CapabilityRight::Reply { endpoint_index: EndpointIndex(1), vcpu: VcpuId(2) }).unwrap();
        assert_eq!(caps.endpoint_handles(EndpointIndex(2)), (9, u32::MAX));
        let bound = CapabilityRight::Reply { endpoint_index: EndpointIndex(2), vcpu: VcpuId(4) };
        caps.install(6, bound).unwrap();
        assert_eq!(caps.endpoint_handles(EndpointIndex(2)), (9, 6));
        caps.remove(6, bound).unwrap();
        assert_eq!(caps.endpoint_handles(EndpointIndex(2)), (9, u32::MAX));
        assert_eq!(caps.endpoint_handles(EndpointIndex(usize::MAX)), (u32::MAX, u32::MAX));
    }
    #[test]
    fn bank_discovery_follows_live_handles_in_a_sparse_namespace() {
        let mut issuer = CapabilityTable::<9>::new();
        issuer.install(1, CapabilityRight::Namespace(VmId(0))).unwrap();
        issuer.install(5, CapabilityRight::MemoryBank(1)).unwrap();
        issuer.install(8, CapabilityRight::MemoryBank(0)).unwrap();
        let (mut first, mut second) = (None, None);
        assert_eq!(issuer.free_bank(), Some(5));
        MemoryBankReservation::reserve(&mut first, &mut issuer, 5).unwrap();
        assert_eq!(issuer.free_bank(), Some(8));
        MemoryBankReservation::reserve(&mut second, &mut issuer, 8).unwrap();
        assert_eq!(issuer.free_bank(), None);
        MemoryBankReservation::cancel(&mut first, &mut issuer, 5).unwrap();
        assert_eq!(issuer.free_bank(), Some(5));
    }
    #[test]
    fn cancelling_a_bank_discards_its_heap_budget_only_on_success() {
        use super::super::guest_memory::HeapBudget;
        let mut issuer = CapabilityTable::<2>::new();
        issuer.install(1, CapabilityRight::MemoryBank(0)).unwrap();
        let mut reservation = None;
        MemoryBankReservation::reserve(&mut reservation, &mut issuer, 1).unwrap();
        let small = HeapBudget::pages(1).unwrap();
        reservation.as_mut().unwrap().heap = small;
        assert!(MemoryBankReservation::cancel(&mut reservation, &mut issuer, 0).is_none());
        assert_eq!(reservation.unwrap().heap, small);
        MemoryBankReservation::cancel(&mut reservation, &mut issuer, 1).unwrap();
        MemoryBankReservation::reserve(&mut reservation, &mut issuer, 1).unwrap();
        assert_eq!(reservation.unwrap().heap, HeapBudget::FULL);
    }
    #[test]
    fn device_assignment_is_bound_to_the_dma_owner_and_consumed_on_success() {
        let mut issuer = CapabilityTable::<3>::new();
        issuer.install(0, CapabilityRight::Namespace(VmId(0))).unwrap();
        issuer.install(1, CapabilityRight::Namespace(VmId(1))).unwrap();
        issuer.install(2, CapabilityRight::DeviceGrant { vm: VmId(1) }).unwrap();
        assert_eq!(issuer.device_grant(0), None);
        assert_eq!(issuer.device_grant(2), None);
        assert_eq!(issuer.device_grant(1), Some(2));
        let mut dest = CapabilityTable::<1>::new();
        assert!(assign_device(&mut issuer, 0, 2, VmId(0), &mut dest).is_none());
        assert!(assign_device(&mut issuer, 0, 2, VmId(1), &mut dest).is_none());
        dest.install(0, CapabilityRight::Wait).unwrap();
        assert!(assign_device(&mut issuer, 1, 2, VmId(1), &mut dest).is_none());
        dest.remove(0, CapabilityRight::Wait).unwrap();
        assign_device(&mut issuer, 1, 2, VmId(1), &mut dest).unwrap();
        assert_eq!(dest.get(0), Some(CapabilityRight::Device));
        assert_eq!(issuer.get(2), None);
        assert_eq!(issuer.device_grant(1), None);
    }
    #[test]
    fn all_transitions_of_a_three_entry_two_frame_namespace_match_the_model() {
        // Every slot is empty or names one of two frames. Enumerating all 27
        // states also covers every successor, regardless of operation history.
        let mut issuer = CapabilityTable::<3>::new();
        issuer.install(0, CapabilityRight::Namespace(VmId(0))).unwrap();
        let page = |index| CapabilityRight::Page { vm: VmId(0), index };
        for frame in 0..2 { issuer.install(frame + 1, page(frame)).unwrap(); }
        for state in 0..27usize {
            let model: [usize; 3] = core::array::from_fn(|i| state / 3usize.pow(i as u32) % 3);
            let mut initial = CapabilityTable::<3>::new();
            for (handle_index, &value) in model.iter().enumerate() {
                if value != 0 { initial.install(handle_index, page(value - 1)).unwrap(); }
            }
            for frame in 0..2 {
                let value = frame + 1;
                for handle_index in 0..3 {
                    let transfer = CapabilityTransfer::resolve(&issuer, 0, ((value << 8) | handle_index) as u32).unwrap();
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
        let mut issuer = CapabilityTable::<3>::new();
        let mut receiver = CapabilityTable::<4>::new();
        issuer.install(0, CapabilityRight::Namespace(VmId(1))).unwrap();
        issuer.install(1, CapabilityRight::Reply { endpoint_index: EndpointIndex(3), vcpu: VcpuId(5) }).unwrap();
        let transfer = CapabilityTransfer::resolve(&issuer, 0, 0x102).unwrap();
        transfer.grant(&mut receiver).unwrap();
        assert_eq!(receiver.get(2), Some(CapabilityRight::Reply { endpoint_index: EndpointIndex(3), vcpu: VcpuId(5) }));
        assert!(CapabilityTransfer::resolve(&issuer, 0, 0x202).is_none());
        transfer.revoke(&mut receiver, |_| unreachable!()).unwrap();
        assert_eq!(receiver.get(2), None);
    }
    #[test]
    fn grants_require_both_handles_and_revocation_matches_the_installed_right() {
        let mut root = CapabilityTable::<4>::new();
        root.install(0, CapabilityRight::Namespace(VmId(2))).unwrap();
        root.install(1, CapabilityRight::Signal(VmId(3))).unwrap();
        root.install(2, CapabilityRight::Device).unwrap();
        root.install(3, CapabilityRight::Wait).unwrap();
        let mut dest = CapabilityTable::<2>::new();
        let grant = CapabilityTransfer::resolve(&root, 0, 0x101).unwrap();
        assert_eq!(grant.vm, VmId(2));
        assert!(CapabilityTransfer::resolve(&root, 1, 0x101).is_none());
        assert!(CapabilityTransfer::resolve(&root, 0, 0x201).is_none());
        assert!(CapabilityTransfer::resolve(&root, 0, 0x1000101).is_none());
        assert_eq!(grant.grant(&mut dest), Some(()));
        assert_eq!(grant.grant(&mut dest), None);
        assert_eq!(CapabilityTransfer::resolve(&root, 0, 0x301).unwrap().revoke(&mut dest, |_| unreachable!()), None);
        assert_eq!(dest.get(1), Some(CapabilityRight::Signal(VmId(3))));
        assert_eq!(grant.revoke(&mut dest, |_| unreachable!()), Some(()));
        assert_eq!(dest.get(1), None);
    }
    #[test]
    fn handles_resolve_only_in_the_callers_namespace() {
        let mut sender = CapabilityTable::<2>::new();
        let mut receiver = CapabilityTable::<2>::new();
        sender.install(0, CapabilityRight::Signal(VmId(3))).unwrap();
        receiver.install(0, CapabilityRight::Wait).unwrap();
        assert_eq!(sender.get(0), Some(CapabilityRight::Signal(VmId(3))));
        assert_eq!(receiver.get(0), Some(CapabilityRight::Wait));
        assert_eq!(sender.install(0, CapabilityRight::Device), None);
        assert_eq!(sender.get(0), Some(CapabilityRight::Signal(VmId(3))));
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
    pub const fn empty() -> Self { Self(AtomicUsize::new(0)) }

    pub fn owner(&self) -> Option<VmId> {
        self.0.load(Acquire).checked_sub(1).map(VmId)
    }

    pub fn claim(&self, leader: VmId, stopping: bool, created: bool) -> Option<()> {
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

// Container tokens never enter guest capability spaces. Only the manager
// can issue these calls. Stopping invalidates the token for new work.
// Retired identities stay sealed even after their backing has been returned.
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
    pub const fn new() -> Self {
        Self { leaders: [ContainerState::Free; N], next: 1 }
    }

    #[cfg(test)]
    fn create(&mut self, leader: VmId, membership: &ContainerMembership) -> Option<ContainerId> {
        self.create_with_grants(leader, membership, ContainerGrants::default())
    }

    pub fn create_with_grants(&mut self, leader: VmId, membership: &ContainerMembership,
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

    pub fn managed_exec_owner(&self, token: ContainerId) -> Option<VmId> {
        let (owner, grants) = self.lookup(token)?;
        grants.managed_exec.then_some(owner)
    }

    #[cfg(test)]
    pub fn active(&self, token: ContainerId) -> Option<VmId> {
        self.lookup(token).map(|(owner, _)| owner)
    }

    pub fn lookup(&self, token: ContainerId) -> Option<(VmId, ContainerGrants)> {
        self.leaders.iter().enumerate().find_map(|(vm, state)| match *state {
            ContainerState::Active(id, grants) if id == token => Some((VmId(vm), grants)),
            _ => None,
        })
    }

    pub fn sealed(&self, leader: VmId) -> bool {
        !matches!(self.leaders.get(leader.0), Some(ContainerState::Active(..)))
    }

    pub fn stop(&mut self, token: ContainerId, busy: impl FnOnce(VmId) -> bool) -> Option<VmId> {
        let i = self.leaders.iter().position(|s| matches!(*s,
            ContainerState::Active(t, _) | ContainerState::Stopping(t) if token == t))?;
        if busy(VmId(i)) { return None; }
        self.leaders[i] = ContainerState::Stopping(token);
        Some(VmId(i))
    }

    // Called under the manager lock after every member has quiesced and
    // its capability space was cleared. Only unbound banks are refundable.
    pub fn finish_stop<const H: usize>(&mut self, leader: VmId,
        owners: &[ContainerMembership; N], banks: &mut [Option<MemoryBankReservation>; N],
        issuer: &mut CapabilityTable<H>, created: impl Fn(VmId) -> bool) -> Option<()> {
        let state_entry @ ContainerState::Stopping(_) = self.leaders.get_mut(leader.0)? else { return None; };
        let owner = Some(leader);
        if owners[leader.0].owner() != owner { return None; }
        let mut launched = false;
        for (vm, memory_bank_index) in banks.iter_mut().enumerate() {
            if owners[vm].owner() != owner { continue; }
            launched |= created(VmId(vm));
            if let Some(reservation) = *memory_bank_index {
                MemoryBankReservation::cancel(memory_bank_index, issuer, reservation.handle)?;
            }
        }
        if launched {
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
    let mut issuer = CapabilityTable::<3>::new();
    for (i, memory_bank_index) in banks.iter_mut().enumerate() {
        issuer.install(i, CapabilityRight::MemoryBank(i)).unwrap();
        MemoryBankReservation::reserve(memory_bank_index, &mut issuer, i).unwrap();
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
        assert_eq!(issuer.get(i as u64), Some(CapabilityRight::MemoryBank(i)));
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
        table.finish_stop(VmId(i), &owners, &mut [None; 300], &mut CapabilityTable::<1>::new(), |_| true).unwrap();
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
