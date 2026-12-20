// SPDX-License-Identifier: GPL-2.0-only
// Virtual TSC: a per-VM strictly increasing time counter that never exposes the host TSC.
#![forbid(unsafe_code)]
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Give each VM a strictly advancing counter across its vCPUs. Guests that
/// calibrate timers divide by the difference between consecutive samples.
/// Within a millisecond expose only read order, never the host TSC.
pub(crate) fn sample(last: &AtomicU64, coarse_ns: u64) -> u64 {
    let mut prior = last.load(Relaxed);
    loop {
        let next = coarse_ns.max(prior.saturating_add(1));
        match last.compare_exchange_weak(prior, next, Relaxed, Relaxed) {
            Ok(_) => return next,
            Err(observed) => prior = observed,
        }
    }
}

#[test]
fn repeated_and_late_samples_advance_only_their_own_vm() {
    let first = AtomicU64::new(0);
    let second = AtomicU64::new(0);
    assert_eq!(sample(&first, 1_000_000), 1_000_000);
    assert_eq!(sample(&first, 1_000_000), 1_000_001);
    assert_eq!(sample(&first, 0), 1_000_002);
    assert_eq!(sample(&second, 1_000_000), 1_000_000);
    assert_eq!(sample(&first, 2_000_000), 2_000_000);
}
