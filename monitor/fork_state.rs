// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
use core::sync::atomic::{AtomicUsize, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ForkState {
    Idle,
    Vforking(usize),
    ExecutingChild,
    ExecutingManagedProcess,
}

// One lease per reserved exec image. A fault can leave the image busy even
// after the descriptor lease is returned for a vfork that won't exec.
#[must_use]
pub(crate) struct ForkLease(AtomicUsize);
const STARTED: usize = 1 << (usize::BITS - 1);
const FIRST_PARENT: usize = 3;

impl ForkLease {
    pub(crate) const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    pub(crate) fn state(&self) -> ForkState {
        match self.0.load(Ordering::Acquire) & !STARTED {
            0 => ForkState::Idle,
            1 => ForkState::ExecutingChild,
            2 => ForkState::ExecutingManagedProcess,
            n => ForkState::Vforking(n - FIRST_PARENT),
        }
    }

    pub(crate) fn claim(&self, owner: ForkState) -> bool {
        let code = match owner {
            ForkState::Idle => return false,
            ForkState::ExecutingChild => 1,
            ForkState::ExecutingManagedProcess => 2,
            ForkState::Vforking(id) if id < STARTED - FIRST_PARENT => FIRST_PARENT + id,
            ForkState::Vforking(_) => return false,
        };
        let old = self.0.load(Ordering::Acquire);
        if old != 0 && !(old == STARTED && matches!(owner, ForkState::Vforking(_))) {
            return false;
        }
        self.0
            .compare_exchange(old, old | code, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    }

    pub(crate) fn started(&self) -> bool {
        self.0.load(Ordering::Acquire) & STARTED != 0
    }
    pub(crate) fn start(&self) {
        self.0.fetch_or(STARTED, Ordering::Release);
    }
    pub(crate) fn cancel(&self) {
        self.0.fetch_and(STARTED, Ordering::Release);
    }

    pub(crate) fn finish(&self, clean: bool) {
        if clean {
            self.0.store(0, Ordering::Release);
        } else if matches!(self.state(), ForkState::ExecutingChild | ForkState::ExecutingManagedProcess) {
            self.cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exec_owners_exclude_each_other_until_exit() {
        let lease = ForkLease::new();
        for owner in [
            ForkState::Vforking(0),
            ForkState::Vforking(3),
            ForkState::ExecutingManagedProcess,
            ForkState::ExecutingChild,
        ] {
            assert!(lease.claim(owner));
            assert_eq!(lease.state(), owner);
            assert!(!lease.claim(ForkState::Vforking(1)));
            lease.start();
            assert!(lease.started());
            assert!(!lease.claim(ForkState::ExecutingManagedProcess));
            lease.finish(true);
            assert_eq!(lease.state(), ForkState::Idle);
            assert!(!lease.started());
        }
    }
    #[test]
    fn fault_keeps_image_unavailable_even_after_vfork_cancel() {
        let lease = ForkLease::new();
        assert!(lease.claim(ForkState::ExecutingChild));
        lease.start();
        lease.finish(false);
        assert!(!lease.claim(ForkState::ExecutingManagedProcess));
        assert!(lease.claim(ForkState::Vforking(7)));
        lease.cancel();
        assert!(lease.started());
        assert!(!lease.claim(ForkState::ExecutingChild));
    }
}

/// The cached address space survives process exit. Starting a new process
/// always requires a register reload, even when its PID matches the old PID.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum ForkGroupState {
    ApplicationCached,
    ApplicationStarting,
    ApplicationRunning,
    ExecCached,
    ExecStarting,
    ExecRunning,
}

pub(crate) struct ForkGroupLifecycle(core::sync::atomic::AtomicU8);

impl ForkGroupLifecycle {
    pub(crate) const fn new() -> Self {
        Self(core::sync::atomic::AtomicU8::new(ForkGroupState::ApplicationCached as u8))
    }

    fn state(&self) -> ForkGroupState {
        use ForkGroupState::*;
        match self.0.load(Ordering::Acquire) {
            n if n == ApplicationStarting as u8 => ApplicationStarting,
            n if n == ApplicationRunning as u8 => ApplicationRunning,
            n if n == ExecCached as u8 => ExecCached,
            n if n == ExecStarting as u8 => ExecStarting,
            n if n == ExecRunning as u8 => ExecRunning,
            _ => ApplicationCached,
        }
    }

    pub(crate) fn uses_exec_image(&self) -> bool {
        use ForkGroupState::*;
        matches!(self.state(), ExecCached | ExecStarting | ExecRunning)
    }

    pub(crate) fn has_exec_parent(&self) -> bool {
        use ForkGroupState::*;
        matches!(self.state(), ExecStarting | ExecRunning)
    }

    // Image replacement and publication run under the thread group lock.
    pub(crate) fn select_image(&self, exec: bool) {
        use ForkGroupState::*;
        let state = if exec { ExecCached } else { ApplicationCached };
        self.0.store(state as u8, Ordering::Release);
    }

    pub(crate) fn publish(&self) {
        use ForkGroupState::*;
        let state = if self.uses_exec_image() { ExecStarting } else { ApplicationStarting };
        self.0.store(state as u8, Ordering::Release);
    }

    pub(crate) fn take_first_entry(&self) -> bool {
        use ForkGroupState::*;
        let current = self.state();
        let running = match current {
            ApplicationStarting => ApplicationRunning,
            ExecStarting => ExecRunning,
            ApplicationCached | ApplicationRunning | ExecCached | ExecRunning => return false,
        };
        self.0.compare_exchange(current as u8, running as u8, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    pub(crate) fn retire(&self) {
        use ForkGroupState::*;
        self.0.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            match n {
                n if n == ExecStarting as u8 || n == ExecRunning as u8 => Some(ExecCached as u8),
                n if n == ApplicationStarting as u8 || n == ApplicationRunning as u8 => Some(ApplicationCached as u8),
                _ => None,
            }
        }).ok();
    }
}

#[test]
fn fork_group_reloads_each_process_and_remembers_only_the_cached_image() {
    let group = ForkGroupLifecycle::new();
    assert!(!group.uses_exec_image());
    for exec in [false, true, true, false] {
        group.select_image(exec);
        assert!(!group.has_exec_parent());
        assert!(!group.take_first_entry());
        group.publish();
        assert_eq!(group.has_exec_parent(), exec);
        assert!(group.take_first_entry());
        assert!(!group.take_first_entry());
        assert_eq!(group.has_exec_parent(), exec);
        group.retire();
        assert_eq!(group.uses_exec_image(), exec);
        assert!(!group.has_exec_parent());
        group.publish();
        group.retire();
        assert!(!group.take_first_entry());
    }
}

// One handoff per container owner. The lease covers vfork through exit.
// Reclaim only after all of the owner's vCPUs have retired.
pub(crate) struct ProcessHandoff {
    pub lease: ForkLease,
    pub group: ForkGroupLifecycle,
    pub exec_pid: core::sync::atomic::AtomicU32,
    // The manager publishes RUNNING before starting the lease. Only the
    // granted exec VM may publish its completion, before waking the manager.
    pub managed_status: core::sync::atomic::AtomicU32,
}

impl ProcessHandoff {
    pub(crate) const fn new() -> Self {
        Self {
            lease: ForkLease::new(),
            group: ForkGroupLifecycle::new(),
            exec_pid: core::sync::atomic::AtomicU32::new(0),
            managed_status: core::sync::atomic::AtomicU32::new(u32::MAX),
        }
    }

    pub(crate) fn reclaim(&self) {
        self.group.select_image(false);
        self.exec_pid.store(0, Ordering::Relaxed);
        self.managed_status.store(u32::MAX, Ordering::Relaxed);
        self.lease.finish(true);
    }
}

#[test]
fn independent_handoffs_survive_other_owner_reclamation() {
    let owners = [const { ProcessHandoff::new() }; 2];
    for (id, owner) in owners.iter().enumerate() {
        assert!(owner.lease.claim(ForkState::Vforking(id)));
        owner.group.select_image(true);
        owner.group.publish();
        owner.exec_pid.store(id as u32 + 1, Ordering::Release);
    }
    owners[0].reclaim();
    assert!(owners[0].lease.claim(ForkState::ExecutingManagedProcess));
    assert!(!owners[0].group.uses_exec_image());
    assert_eq!(owners[0].exec_pid.load(Ordering::Acquire), 0);
    assert_eq!(owners[1].lease.state(), ForkState::Vforking(1));
    assert!(owners[1].group.has_exec_parent());
    assert_eq!(owners[1].exec_pid.load(Ordering::Acquire), 2);
}

use super::guest_memory_layout::{DomainKind, LaunchGrants};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReservedGroup {
    Fork(usize),
    Exec(usize),
}

/// Dense storage for reserved process VMs only. A service or ordinary process
/// consumes no thread group here, even when it sits between two reservations.
pub(crate) struct ReservedGroups<const N: usize> {
    pub forks: usize,
    pub execs: usize,
    pub index: [Option<ReservedGroup>; N],
    pub helpers: usize,
    pub ranges: [core::ops::Range<usize>; N],
}

impl<const N: usize> ReservedGroups<N> {
    pub(crate) const fn from_components(domain_kinds: &[DomainKind; N]) -> Self {
        let mut groups = Self {
            forks: 0,
            execs: 0,
            index: [None; N],
            helpers: 0,
            ranges: [const { 0..0 }; N],
        };
        let mut vm = 0;
        while vm < N {
            if let DomainKind::Process(grant @ (
                LaunchGrants::FORK_GROUP | LaunchGrants::EXEC_GROUP | LaunchGrants::RESERVED_EXEC
            )) = domain_kinds[vm] {
                let start = groups.helpers;
                groups.helpers += grant.contexts - 1;
                groups.ranges[vm] = start..groups.helpers;
                groups.index[vm] = Some(if matches!(grant, LaunchGrants::FORK_GROUP) {
                    groups.forks += 1;
                    ReservedGroup::Fork(groups.forks - 1)
                } else {
                    groups.execs += 1;
                    ReservedGroup::Exec(groups.execs - 1)
                });
            }
            vm += 1;
        }
        groups
    }
}

#[test]
fn repeated_launch_grants_get_independent_thread_groups() {
    use DomainKind::{Process, Service};
    let groups = ReservedGroups::from_components(&[
        Service, Process(LaunchGrants::EXEC_GROUP), Process(LaunchGrants::FORK_GROUP),
        Process(LaunchGrants::APPLICATION), Process(LaunchGrants::FORK_GROUP),
        Service, Process(LaunchGrants::EXEC_GROUP), Process(LaunchGrants::RESERVED_EXEC),
    ]);
    assert_eq!((groups.forks, groups.execs), (2, 3));
    let mut next = 0;
    for vm in [1, 2, 4, 6, 7] {
        assert_eq!(groups.ranges[vm].start, next);
        next = groups.ranges[vm].end;
    }
    assert_eq!(next, groups.helpers);
    assert_eq!(next, 2 * (LaunchGrants::EXEC_GROUP.contexts + LaunchGrants::FORK_GROUP.contexts - 2));
    use ReservedGroup::{Exec, Fork};
    assert_eq!(groups.index, [
        None, Some(Exec(0)), Some(Fork(0)), None, Some(Fork(1)),
        None, Some(Exec(1)), Some(Exec(2)),
    ]);
    let empty = ReservedGroups::from_components(&[Service]);
    assert_eq!((empty.forks, empty.execs, empty.helpers), (0, 0, 0));
}
