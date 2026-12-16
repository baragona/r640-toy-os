#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// VM slot lifecycle: decodes resource-manager runtime requests and tracks admission state (vacant, live, ready, retiring) per VM slot.
use super::{
    capabilities::{Right, Space},
    resource_manager_calls::*,
};

use super::guest_memory_layout::EXTRA_REPLIES;
fn reply_slot(mailbox: usize) -> Option<usize> {
    use super::guest_memory_layout::{PEER_ENDPOINTS, PRIMARY_ENDPOINTS, SOCKET_ENDPOINTS};
    // Mailbox identities retain the bank stride, but only live endpoints
    // need a slot in the manager's capability namespace.
    let index = if mailbox < PRIMARY_ENDPOINTS {
        mailbox
    } else if mailbox >= super::guest_memory_layout::SECOND_MAILBOX_BASE {
        let slot = mailbox - super::guest_memory_layout::SECOND_MAILBOX_BASE;
        if slot >= super::guest_memory_layout::ADDITIONAL_ENDPOINTS { return None; }
        PRIMARY_ENDPOINTS + PEER_ENDPOINTS + slot
    } else {
        let peer = mailbox.checked_sub(SOCKET_ENDPOINTS)?;
        if peer >= PEER_ENDPOINTS { return None; }
        PRIMARY_ENDPOINTS + peer
    };
    Some(if index < 4 { 16 + index } else { EXTRA_REPLIES + index - 4 })
}

#[derive(Debug, PartialEq, Eq)]
pub enum RuntimeRequest {
    Wait,
    Count(usize),
    ExitStatus(usize),
    Create { vm: usize, slot: usize, argument: u16, parked: bool },
    Activate { vm: usize, slot: usize, enabled: bool },
    Page { vm: usize, index: usize, writable: Option<bool> },
    HeapPages { vm: usize, pages: u32 },
    Capacity { vcpus: usize, cores: u32 },
    Placement { vm: usize, mask: u32 },
    Quantum { vm: usize, ticks: u32 },
}

impl RuntimeRequest {
    pub fn decode<const S: usize>(space: &Space<S>, op: u32, value: u32) -> Option<Self> {
        if matches!(op & !255, MAP_READ | MAP_WRITE | UNMAP) {
            let Right::Namespace(vm) = space.get(u64::from(op & 255))? else { return None };
            let Right::Page { vm: owner, index } = space.get(u64::from(value))? else { return None };
            if vm != owner || index >= PAGE_SLOTS { return None; }
            return Some(Self::Page { vm, index, writable: match op & !255 {
                MAP_READ => Some(false), MAP_WRITE => Some(true), _ => None,
            }});
        }
        match (op & !255, space.get(u64::from(op & 255))?) {
            (CREATE_VM, Right::Namespace(vm))
                if value & !(CREATE_PARKED | 0x00ff_ffff) == 0 && matches!(space.get(u64::from(value as u8)), Some(Right::Schedule { vm: owner, vcpus: 1.., .. }) if owner == vm) =>
                Some(Self::Create { vm, slot: 0, argument: (value >> 8) as u16, parked: value & CREATE_PARKED != 0 }),
            (CREATE_VCPU, Right::Schedule { vm, vcpus, .. }) if value > 0 && (value as usize) < vcpus =>
                Some(Self::Create { vm, slot: value as usize, argument: 0, parked: false }),
            (SUSPEND | RESUME, Right::Schedule { vm, vcpus, .. }) if (value as usize) < vcpus =>
                Some(Self::Activate { vm, slot: value as usize, enabled: op & !255 == RESUME }),
            (WAIT, Right::Wait) => Some(Self::Wait),
            (EXIT_STATUS, Right::Schedule { vm, .. }) => Some(Self::ExitStatus(vm)),
            (REMAINING_COUNT, Right::Schedule { vm, .. }) => Some(Self::Count(vm)),
            (SET_HEAP_PAGES, Right::Namespace(vm)) => Some(Self::HeapPages { vm, pages: value }),
            (CAPACITY, Right::Schedule { vcpus, cores, .. }) => Some(Self::Capacity { vcpus, cores }),
            (SET_AFFINITY, Right::Schedule { vm, cores, .. }) if value != 0 && value & !cores == 0 =>
                Some(Self::Placement { vm, mask: value }),
            (SET_QUANTUM, Right::Schedule { vm, .. }) if value != 0 =>
                Some(Self::Quantum { vm, ticks: value }),
            _ => None,
        }
    }
}

// A slot starts vacant. Retirement is terminal until its VMCS is explicitly
// provisioned again. Each transition is atomic with a simultaneous retirement.
pub struct Admission(core::sync::atomic::AtomicU8);
impl Admission {
    // A live slot may independently be enabled by its manager and have a
    // context ready to execute. Vacant and retiring slots carry neither bit.
    const VACANT: u8 = 0;
    const LIVE: u8 = 1;
    const ENABLED: u8 = 2;
    const READY: u8 = 4;
    const RETIRING: u8 = 8;

    pub const fn new() -> Self { Self(core::sync::atomic::AtomicU8::new(Self::VACANT)) }

    pub fn provision(&self, enabled: bool, ready: bool) -> Option<()> {
        use core::sync::atomic::Ordering::*;
        let initial = Self::LIVE | u8::from(enabled) * Self::ENABLED | u8::from(ready) * Self::READY;
        self.0.compare_exchange(Self::VACANT, initial, AcqRel, Acquire).ok().map(|_| ())
    }
    pub fn request_retirement(&self) -> Option<()> {
        use core::sync::atomic::Ordering::*;
        self.0.fetch_update(AcqRel, Acquire, |state| {
            (state != Self::VACANT).then_some(Self::RETIRING)
        }).ok().map(|_| ())
    }
    pub fn retiring(&self) -> bool {
        self.0.load(core::sync::atomic::Ordering::Acquire) == Self::RETIRING
    }
    pub fn retire(&self) { self.0.store(Self::VACANT, core::sync::atomic::Ordering::Release); }

    fn update_live(&self, flag: u8, set: bool) -> Option<()> {
        use core::sync::atomic::Ordering::*;
        self.0.fetch_update(AcqRel, Acquire, |state| {
            (state & Self::LIVE != 0).then_some(if set { state | flag } else { state & !flag })
        }).ok().map(|_| ())
    }
    pub fn set_context_ready(&self, ready: bool) { let _ = self.update_live(Self::READY, ready); }
    pub fn runnable(&self) -> bool {
        self.0.load(core::sync::atomic::Ordering::Acquire) == (Self::LIVE | Self::ENABLED | Self::READY)
    }
    pub fn activate(&self, enabled: bool) -> Option<()> { self.update_live(Self::ENABLED, enabled) }
}

// Both object identities come from manager capabilities. The operand names
// a mailbox handle and a VM-local vCPU slot, never a global vCPU number.
pub fn bind_reply<const S: usize>(
    authority: &mut Space<S>, schedule: u32, operand: u32, bases: &[usize], created: &[bool],
) -> Option<()> {
    let Right::Schedule { vm, vcpus, .. } = authority.get(u64::from(schedule))? else { return None };
    let Right::Mailbox(mailbox) = authority.get(u64::from(operand >> 8))? else { return None };
    let slot = (operand & 255) as usize;
    let id = bases.get(vm)?.checked_add(slot)?;
    if slot >= vcpus || !*created.get(id)? { return None; }
    authority.install(reply_slot(mailbox)?, Right::Reply { mailbox, vcpu: id })
}

// Only the manager grants capabilities into guest namespaces. Its single
// command stream serializes the delegated-copy check with grants and revokes.
pub fn unbind_reply<const S: usize>(
    authority: &mut Space<S>, mailbox_handle: u32, delegated: impl FnOnce(Right) -> bool,
) -> Option<()> {
    let Right::Mailbox(mailbox) = authority.get(u64::from(mailbox_handle))? else { return None };
    let slot = reply_slot(mailbox)?;
    let right = authority.get(slot as u64)?;
    if !matches!(right, Right::Reply { mailbox: bound, .. } if bound == mailbox) || delegated(right) {
        return None;
    }
    authority.remove(slot, right)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn creating_a_vm_requires_its_namespace_and_matching_schedule() {
        let mut caps = Space::<3>::new();
        caps.install(0, Right::Namespace(1)).unwrap();
        caps.install(1, Right::Schedule { vm: 1, vcpus: 1, cores: 1 }).unwrap();
        caps.install(2, Right::Schedule { vm: 2, vcpus: 1, cores: 1 }).unwrap();
        assert_eq!(RuntimeRequest::decode(&caps, CREATE_VM, 1), Some(RuntimeRequest::Create { vm: 1, slot: 0, argument: 0, parked: false }));
        for (op, value) in [(CREATE_VM, 2), (CREATE_VM | 1, 1), (CREATE_VM, u32::MAX)] {
            assert_eq!(RuntimeRequest::decode(&caps, op, value), None);
        }
    }
    #[test]
    fn creation_publishes_only_the_requested_initial_state() {
        let slot = Admission::new();
        slot.set_context_ready(true);
        slot.provision(false, true).unwrap();
        assert!(!slot.runnable());
        assert!(slot.provision(true, true).is_none());
        assert!(!slot.runnable());
        slot.activate(true).unwrap();
        assert!(slot.runnable());
        slot.request_retirement().unwrap();
        slot.set_context_ready(true);
        assert!(slot.retiring());
        slot.retire();
        slot.set_context_ready(true);
        slot.provision(true, false).unwrap();
        assert!(!slot.runnable());
    }

    #[test]
    fn publishing_a_context_cannot_resume_a_suspended_vcpu() {
        let slot = Admission::new();
        slot.provision(true, false).unwrap();
        assert!(!slot.runnable());
        slot.activate(false).unwrap();
        slot.set_context_ready(true);
        assert!(!slot.runnable());
        slot.activate(true).unwrap();
        assert!(slot.runnable());
        slot.set_context_ready(false);
        assert!(!slot.runnable());
    }
    #[test]
    fn runtime_creation_requires_a_secondary_slot_in_the_scheduling_grant() {
        let mut caps = Space::<2>::new();
        caps.install(1, Right::Schedule { vm: 4, vcpus: 3, cores: 1 }).unwrap();
        assert_eq!(RuntimeRequest::decode(&caps, CREATE_VCPU | 1, 2),
            Some(RuntimeRequest::Create { vm: 4, slot: 2, argument: 0, parked: false }));
        for (op, slot) in [(CREATE_VCPU, 1), (CREATE_VCPU | 1, 0),
                           (CREATE_VCPU | 1, 3), (CREATE_VCPU | 1, u32::MAX)] {
            assert_eq!(RuntimeRequest::decode(&caps, op, slot), None);
        }
    }
    #[test]
    fn creation_options_require_matching_grants_and_reject_reserved_bits() {
        let mut caps = Space::<3>::new();
        caps.install(0, Right::Namespace(1)).unwrap();
        caps.install(1, Right::Schedule { vm: 1, vcpus: 1, cores: 1 }).unwrap();
        let operand = create_operand(1, u16::MAX, true);
        assert_eq!(RuntimeRequest::decode(&caps, CREATE_VM, operand),
            Some(RuntimeRequest::Create { vm: 1, slot: 0, argument: u16::MAX, parked: true }));
        assert_eq!(RuntimeRequest::decode(&caps, CREATE_VM, operand | (1 << 24)), None);
        assert_eq!(RuntimeRequest::decode(&caps, CREATE_VM, create_operand(2, 5, true)), None);
    }
    #[test]
    fn retirement_of_a_suspended_slot_cannot_be_cancelled_by_a_resume() {
        let slot = Admission::new();
        assert!(slot.request_retirement().is_none());
        slot.provision(true, true).unwrap();
        slot.activate(false).unwrap();
        slot.request_retirement().unwrap();
        assert!(slot.retiring());
        assert!(slot.activate(true).is_none());
        assert!(!slot.runnable());
        slot.retire();
        assert!(!slot.retiring());
        assert!(slot.request_retirement().is_none());
    }
    #[test]
    fn suspension_cannot_activate_a_vacant_or_retired_slot() {
        let slot = Admission::new();
        assert_eq!(slot.activate(true), None);
        slot.provision(true, true).unwrap();
        assert!(slot.runnable());
        slot.activate(false).unwrap();
        assert!(!slot.runnable());
        slot.activate(true).unwrap();
        assert!(slot.runnable());
        slot.retire();
        assert_eq!(slot.activate(true), None);
        assert!(!slot.runnable());
        let mut caps = Space::<2>::new();
        caps.install(1, Right::Schedule { vm: 4, vcpus: 2, cores: 1 }).unwrap();
        assert_eq!(RuntimeRequest::decode(&caps, SUSPEND | 1, 1), Some(RuntimeRequest::Activate { vm: 4, slot: 1, enabled: false }));
        assert_eq!(RuntimeRequest::decode(&caps, RESUME | 1, 2), None);
        assert_eq!(RuntimeRequest::decode(&caps, SUSPEND, 0), None);
    }

    #[test]
    fn a_mapping_requires_the_matching_namespace_and_owned_frame() {
        let mut caps = Space::<4>::new();
        caps.install(0, Right::Namespace(3)).unwrap();
        caps.install(1, Right::Namespace(1)).unwrap();
        caps.install(2, Right::Page { vm: 3, index: 2 }).unwrap();
        for (op, writable) in [(MAP_READ, Some(false)), (MAP_WRITE, Some(true)), (UNMAP, None)] {
            assert_eq!(RuntimeRequest::decode(&caps, op, 2), Some(RuntimeRequest::Page { vm: 3, index: 2, writable }));
            assert_eq!(RuntimeRequest::decode(&caps, op | 1, 2), None);
            assert_eq!(RuntimeRequest::decode(&caps, op, 3), None);
        }
    }
    #[test]
    fn binding_requires_mailbox_and_schedule_rights_and_a_created_local_slot() {
        let mut caps = Space::<48>::new();
        caps.install(0, Right::Schedule { vm: 1, vcpus: 2, cores: 1 }).unwrap();
        caps.install(45, Right::Mailbox(0)).unwrap();
        let created = [true, false, true, true];
        for (schedule, operand) in [(1, 45 << 8), (0, 44 << 8), (0, 45 << 8), (0, 45 << 8 | 2)] {
            assert_eq!(bind_reply(&mut caps, schedule, operand, &[0, 1], &created), None);
            assert_eq!(caps.get(16), None);
        }
        assert_eq!(bind_reply(&mut caps, 0, 45 << 8 | 1, &[0, 1], &created), Some(()));
        assert_eq!(caps.get(16), Some(Right::Reply { mailbox: 0, vcpu: 2 }));
        assert_eq!(bind_reply(&mut caps, 0, 45 << 8 | 1, &[0, 1], &created), None);
    }
    #[test]
    fn rebinding_requires_revocation_of_every_delegated_copy() {
        let mut issuer = Space::<48>::new();
        issuer.install(0, Right::Schedule { vm: 0, vcpus: 2, cores: 1 }).unwrap();
        issuer.install(6, Right::Namespace(0)).unwrap();
        issuer.install(45, Right::Mailbox(0)).unwrap();
        let mut receiver = Space::<2>::new();
        bind_reply(&mut issuer, 0, 45 << 8, &[0], &[true; 2]).unwrap();
        let aliases = [0, 1].map(|slot|
            super::super::capabilities::Transfer::resolve(&issuer, 6, 16 << 8 | slot).unwrap());
        for alias in &aliases { alias.grant(&mut receiver).unwrap(); }
        for alias in &aliases {
            assert!(unbind_reply(&mut issuer, 45, |r| receiver.contains(r)).is_none());
            alias.revoke(&mut receiver, |_| unreachable!()).unwrap();
        }
        assert!(unbind_reply(&mut issuer, 16, |_| false).is_none());
        unbind_reply(&mut issuer, 45, |r| receiver.contains(r)).unwrap();
        bind_reply(&mut issuer, 0, 45 << 8 | 1, &[0], &[true; 2]).unwrap();
        assert_eq!(issuer.get(16), Some(Right::Reply { mailbox: 0, vcpu: 1 }));
        assert_eq!(receiver.get(0), None);
        assert_eq!(receiver.get(1), None);
    }
    #[test]
    fn runtime_requests_resolve_the_object_from_the_capability() {
        let mut caps = Space::<3>::new();
        caps.install(2, Right::Schedule { vm: 4, vcpus: 2, cores: 3 }).unwrap();
        caps.install(0, Right::Wait).unwrap();
        assert_eq!(RuntimeRequest::decode(&caps, WAIT, 0), Some(RuntimeRequest::Wait));
        assert_eq!(RuntimeRequest::decode(&caps, EXIT_STATUS | 2, 0), Some(RuntimeRequest::ExitStatus(4)));
        assert_eq!(RuntimeRequest::decode(&caps, EXIT_STATUS, 0), None);
        assert_eq!(RuntimeRequest::decode(&caps, REMAINING_COUNT | 2, 0), Some(RuntimeRequest::Count(4)));
        assert_eq!(RuntimeRequest::decode(&caps, SET_QUANTUM | 2, 17), Some(RuntimeRequest::Quantum { vm: 4, ticks: 17 }));
        for (op, value) in [(WAIT | 2, 0), (SET_QUANTUM, 17), (SET_QUANTUM | 2, 0),
                            (SET_AFFINITY | 2, 4), (REMAINING_COUNT | 1, 0)] {
            assert_eq!(RuntimeRequest::decode(&caps, op, value), None);
        }
    }
    #[test]
    fn runtime_placement_and_capacity_require_the_referenced_scheduling_grant() {
        let mut caps = Space::<4>::new();
        caps.install(
            2,
            Right::Schedule {
                vm: 0,
                vcpus: 3,
                cores: 0b101,
            },
        )
        .unwrap();
        caps.install(0, Right::Wait).unwrap();
        assert_eq!(RuntimeRequest::decode(&caps, CAPACITY | 2, 0), Some(RuntimeRequest::Capacity { vcpus: 3, cores: 0b101 }));
        assert_eq!(RuntimeRequest::decode(&caps, CAPACITY, 0), None);
        for mask in 0..8 {
            let expected = matches!(mask, 1 | 4 | 5).then_some(RuntimeRequest::Placement { vm: 0, mask });
            assert_eq!(RuntimeRequest::decode(&caps, SET_AFFINITY | 2, mask), expected);
            assert_eq!(RuntimeRequest::decode(&caps, SET_AFFINITY, mask), None);
        }
    }
}

/// The manager has one exec VM. Keep its last completion readable until the
/// owner observes it, then allow that VM to accept a replacement launch.
pub struct ExecReceipt {
    pid: Option<u32>,
    observed: bool,
}

impl ExecReceipt {
    pub const fn new() -> Self { Self { pid: None, observed: true } }
    pub fn available(&self) -> bool { self.observed }
    pub fn started(&mut self, pid: u32) { self.pid = Some(pid); self.observed = false; }
    pub fn status(&mut self, pid: u32, status: u32) -> Option<u32> {
        if self.pid != Some(pid) { return None; }
        if status != EXEC_RUNNING { self.observed = true; }
        Some(status)
    }
}

#[test]
fn only_the_matching_terminal_receipt_releases_the_exec_slot() {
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
fn manager_reply_slots_pack_only_configured_endpoints() {
    use super::guest_memory_layout::{PEER_ENDPOINTS, PRIMARY_ENDPOINTS, SOCKET_ENDPOINTS};
    use super::guest_memory_layout::{SECOND_MAILBOX_BASE, ADDITIONAL_ENDPOINTS};
    let end = EXTRA_REPLIES + PRIMARY_ENDPOINTS + PEER_ENDPOINTS + ADDITIONAL_ENDPOINTS - 4;
    assert_eq!(end, super::guest_memory_layout::REPLY_END);
    let expected = (16..20).chain(EXTRA_REPLIES..end);
    let mailboxes = (0..PRIMARY_ENDPOINTS).chain(SOCKET_ENDPOINTS..SOCKET_ENDPOINTS + PEER_ENDPOINTS)
        .chain(SECOND_MAILBOX_BASE..SECOND_MAILBOX_BASE + ADDITIONAL_ENDPOINTS);
    assert!(mailboxes.map(reply_slot).eq(expected.map(Some)));
    for gap in PRIMARY_ENDPOINTS..SOCKET_ENDPOINTS { assert_eq!(reply_slot(gap), None); }
    for gap in SOCKET_ENDPOINTS + PEER_ENDPOINTS..SECOND_MAILBOX_BASE { assert_eq!(reply_slot(gap), None); }
    assert_eq!(reply_slot(SECOND_MAILBOX_BASE + ADDITIONAL_ENDPOINTS), None);
    assert_eq!(reply_slot(usize::MAX), None);
}

#[test]
fn reply_grants_keep_handle_bits_above_the_low_byte() {
    use super::capabilities::Transfer;
    let mut issuer = Space::<257>::new();
    let mut service = Space::<8>::new();
    issuer.install(0, Right::Namespace(3)).unwrap();
    let right = Right::Reply { mailbox: 42, vcpu: 5 };
    issuer.install(256, right).unwrap();
    let (_, reply) = issuer.mailbox_handles(42);
    assert_eq!(reply, 256);
    let transfer = Transfer::resolve(&issuer, 0, reply << 8 | 7).unwrap();
    transfer.grant(&mut service).unwrap();
    assert_eq!(service.get(7), Some(right));
    transfer.revoke(&mut service, |_| unreachable!()).unwrap();
    assert_eq!(service.get(7), None);
}

// One manager allocates and returns slots. A queue id stays stable even when
// a different vCPU later receives the same physical VMCS page.
pub struct VcpuSlots<const N: usize>([usize; N]);

impl<const N: usize> VcpuSlots<N> {
    pub const fn new() -> Self {
        Self([N; N])
    }

    pub fn lookup(&self, id: usize) -> Option<usize> {
        let slot = *self.0.get(id)?;
        (slot < N).then_some(slot)
    }

    pub fn allocate(&mut self, id: usize) -> Option<usize> {
        if self.lookup(id).is_some() { return None; }
        let mut used = [false; N];
        for i in 0..N {
            if let Some(slot) = self.lookup(i) { used[slot] = true; }
        }
        let slot = used.iter().position(|busy| !busy)?;
        *self.0.get_mut(id)? = slot;
        Some(slot)
    }

    pub fn release(&mut self, id: usize) -> Option<()> {
        self.lookup(id)?;
        *self.0.get_mut(id)? = N;
        Some(())
    }
}

#[test]
fn cleared_vmcs_storage_can_move_to_a_different_queue() {
    let mut slots = VcpuSlots::<3>::new();
    let a = slots.allocate(2).unwrap();
    let b = slots.allocate(0).unwrap();
    assert_ne!(a, b);
    assert!(slots.allocate(2).is_none());
    slots.release(2).unwrap();
    assert_eq!(slots.allocate(1), Some(a));
    assert_eq!(slots.lookup(0), Some(b));
    assert!(slots.release(2).is_none());
    assert!(slots.lookup(2).is_none());
}
