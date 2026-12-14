// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
use core::sync::atomic::{AtomicU64, Ordering::{Acquire, AcqRel}};

// One atomic snapshot prevents mixing an old membership with a new epoch.
// Static grants only lose members, so at most 32 increments are possible.
#[repr(C, align(4096))]
pub struct Control(AtomicU64);
const EPOCH: u64 = 1 << 32;
const PAIR: u64 = EPOCH | 0b11;

impl Control {
    pub const fn pair() -> Self { Self(AtomicU64::new(PAIR)) }

    pub fn pair_live(&self) -> bool { self.0.load(Acquire) == PAIR }

    // Monitor only. Simultaneous exits may arrive on different cores.
    pub fn depart(&self, member: u32) {
        let Some(bit) = 1u32.checked_shl(member) else { return };
        let _ = self.0.fetch_update(AcqRel, Acquire, |old| {
            (old & bit as u64 != 0).then(|| (old & !(bit as u64)) + EPOCH)
        });
    }
}

#[test]
fn concurrent_departures_change_epoch_once_per_member() {
    let page = Control(AtomicU64::new(EPOCH | 0b111));
    std::thread::scope(|s| {
        for i in [0, 2, 0, 32, 2] { let p = &page; s.spawn(move || p.depart(i)); }
    });
    assert_eq!(page.0.load(Acquire), 3 * EPOCH | 2);
    assert!(!page.pair_live());
}
