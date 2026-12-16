// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
use core::sync::atomic::{AtomicUsize, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForkState {
    Idle,
    Vforking(usize),
    ExecutingChild,
    ExecutingManagedProcess,
}

// One lease per reserved exec image. A fault can leave the image busy even
// after the descriptor lease is returned for a vfork that won't exec.
pub struct ForkLease(AtomicUsize);
const STARTED: usize = 1 << (usize::BITS - 1);
const FIRST_PARENT: usize = 3;

impl ForkLease {
    pub const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    pub fn state(&self) -> ForkState {
        match self.0.load(Ordering::Acquire) & !STARTED {
            0 => ForkState::Idle,
            1 => ForkState::ExecutingChild,
            2 => ForkState::ExecutingManagedProcess,
            n => ForkState::Vforking(n - FIRST_PARENT),
        }
    }

    pub fn claim(&self, owner: ForkState) -> bool {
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

    pub fn started(&self) -> bool {
        self.0.load(Ordering::Acquire) & STARTED != 0
    }
    pub fn start(&self) {
        self.0.fetch_or(STARTED, Ordering::Release);
    }
    pub fn cancel(&self) {
        self.0.fetch_and(STARTED, Ordering::Release);
    }

    pub fn finish(&self, clean: bool) {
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
