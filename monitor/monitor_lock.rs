// SPDX-License-Identifier: GPL-2.0-only
// SAFETY: The exclusive guard serializes access to the protected UnsafeCell.
#![allow(unsafe_code)]
// Spin lock for monitor-global state; access goes through a closure so no reference escapes the lock.
// Exclusive access to permanent monitor-owned state.
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

pub(crate) struct MonitorLock<T> {
    held: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: access to T is exclusive and ordered by acquire/release. The
// closure cannot return a reference borrowed from the protected value.
unsafe impl<T: Send> Sync for MonitorLock<T> {}

#[must_use]
struct LockGuard<'a, T>(&'a MonitorLock<T>);
impl<T> LockGuard<'_, T> {
    fn apply<R>(self, f: impl FnOnce(&mut T) -> R) -> R {
        // SAFETY: successful acquisition is the sole constructor. This guard
        // cannot be cloned; dropping it releases the lock even on unwind.
        f(unsafe { &mut *self.0.value.get() })
    }
}
impl<T> Drop for LockGuard<'_, T> {
    fn drop(&mut self) {
        self.0.held.store(false, Ordering::Release);
    }
}
impl<T> MonitorLock<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self {
            held: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }
    fn try_lock(&self) -> Option<LockGuard<'_, T>> {
        self.held
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        Some(LockGuard(self))
    }
    pub(crate) fn wait<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        loop {
            if let Some(guard) = self.try_lock() {
                return guard.apply(f);
            }
            core::hint::spin_loop();
        }
    }
    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        Some(self.try_lock()?.apply(f))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_panic_releases_the_lock_and_contenders_cannot_modify_its_value() {
        let value = MonitorLock::new(4);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            value.wait(|n| {
                *n += 1;
                assert!(value.with(|n| *n = 0).is_none());
                panic!("exercise guard drop");
            })
        }));
        assert!(result.is_err());
        assert_eq!(value.with(|n| *n), Some(5));
    }
}
