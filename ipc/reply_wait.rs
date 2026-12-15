// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
#[cfg(loom)]
use loom::sync::atomic as atomic;
#[cfg(not(loom))]
use core::sync::atomic;
use atomic::{AtomicU8, Ordering::{Acquire, Release, SeqCst}};

// The client parks its queue slot before arming. Pair the two store-load
// barriers so either the client sees the reply or the server sees the arm.
pub fn arm(flag: &AtomicU8, unread: impl FnOnce() -> bool) -> bool {
    flag.store(1, Release);
    atomic::fence(SeqCst);
    !unread()
}

// Called after publishing the reply with release ordering.
pub fn needs_wake(flag: &AtomicU8) -> bool {
    atomic::fence(SeqCst);
    flag.load(Acquire) != 0
}
