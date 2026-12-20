// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
use core::marker::PhantomData;

/// A version for one kind of reusable resource. Saturation forces a refresh
/// forever because subsequent changes can no longer increment the counter.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Generation<T>(u64, PhantomData<T>);

impl<T> Generation<T> {
    pub(crate) const UNSEEN: Self = Self::new(u64::MAX);

    pub(crate) const fn new(value: u64) -> Self {
        Self(value, PhantomData)
    }

    pub(crate) fn needs_refresh(&self, previous: &Self) -> bool {
        self.0 == u64::MAX || self.0 != previous.0
    }

    #[cfg(test)]
    pub fn value(&self) -> u64 {
        self.0
    }
}

#[test]
fn saturation_never_suppresses_refresh() {
    let current = Generation::<()>::new(1);
    assert!(current.needs_refresh(&Generation::UNSEEN));
    assert!(!current.needs_refresh(&current));
    assert!(Generation::new(2).needs_refresh(&current));
    assert!(Generation::<()>::UNSEEN.needs_refresh(&Generation::UNSEEN));
}
