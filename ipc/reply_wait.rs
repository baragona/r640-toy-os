// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Park/wake handshake for RPC replies: the client arms a flag and the server
// checks it after publishing, so neither side misses the other.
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
    if !unread() { return true; }
    // The reply arrived before parking. Withdraw the hint before slot reuse.
    flag.store(0, Release);
    false
}

// Called after publishing the reply with release ordering.
pub fn needs_wake(flag: &AtomicU8) -> bool {
    atomic::fence(SeqCst);
    flag.load(Acquire) != 0
}

// A polling guest may yield until either publication or the next timer tick.
// This flag is independent of admission, suspension and indefinite waits.
#[derive(Debug)]
pub struct PollWait(AtomicU8);

impl PollWait {
    #[cfg(not(loom))]
    pub const fn new() -> Self { Self(AtomicU8::new(0)) }
    #[cfg(loom)]
    pub fn new() -> Self { Self(AtomicU8::new(0)) }

    pub fn park(&self, ready: impl FnOnce() -> bool) {
        arm(&self.0, ready);
    }

    pub fn is_parked(&self) -> bool { self.0.load(Acquire) != 0 }

    pub fn notify(&self) -> bool {
        needs_wake(&self.0) && self.expire()
    }

    pub fn expire(&self) -> bool {
        self.is_parked() && self.0.swap(0, atomic::Ordering::AcqRel) != 0
    }
}
