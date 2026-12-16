// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
use core::sync::atomic::{AtomicUsize, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForkState {
    Idle,
    Vfork(usize),
    ForkExec,
    ManagerExec,
}

// One lease per reserved exec image. A fault can leave the image busy even
// after the descriptor lease is returned for a vfork that won't exec.
pub struct ForkSlot(AtomicUsize);
const STARTED: usize = 1 << (usize::BITS - 1);
const FIRST_PARENT: usize = 3;

impl ForkSlot {
    pub const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    pub fn state(&self) -> ForkState {
        match self.0.load(Ordering::Acquire) & !STARTED {
            0 => ForkState::Idle,
            1 => ForkState::ForkExec,
            2 => ForkState::ManagerExec,
            n => ForkState::Vfork(n - FIRST_PARENT),
        }
    }

    pub fn claim(&self, owner: ForkState) -> bool {
        let code = match owner {
            ForkState::Idle => return false,
            ForkState::ForkExec => 1,
            ForkState::ManagerExec => 2,
            ForkState::Vfork(id) if id < STARTED - FIRST_PARENT => FIRST_PARENT + id,
            ForkState::Vfork(_) => return false,
        };
        let old = self.0.load(Ordering::Acquire);
        if old != 0 && !(old == STARTED && matches!(owner, ForkState::Vfork(_))) {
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
        } else if matches!(self.state(), ForkState::ForkExec | ForkState::ManagerExec) {
            self.cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exec_owners_exclude_each_other_until_exit() {
        let slot = ForkSlot::new();
        for owner in [
            ForkState::Vfork(0),
            ForkState::Vfork(3),
            ForkState::ManagerExec,
            ForkState::ForkExec,
        ] {
            assert!(slot.claim(owner));
            assert_eq!(slot.state(), owner);
            assert!(!slot.claim(ForkState::Vfork(1)));
            slot.start();
            assert!(slot.started());
            assert!(!slot.claim(ForkState::ManagerExec));
            slot.finish(true);
            assert_eq!(slot.state(), ForkState::Idle);
            assert!(!slot.started());
        }
    }
    #[test]
    fn fault_keeps_image_unavailable_even_after_vfork_cancel() {
        let slot = ForkSlot::new();
        assert!(slot.claim(ForkState::ForkExec));
        slot.start();
        slot.finish(false);
        assert!(!slot.claim(ForkState::ManagerExec));
        assert!(slot.claim(ForkState::Vfork(7)));
        slot.cancel();
        assert!(slot.started());
        assert!(!slot.claim(ForkState::ForkExec));
    }
}
