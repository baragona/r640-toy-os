// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
use core::sync::atomic::{AtomicU64, Ordering::{Acquire, AcqRel}};

// One atomic snapshot prevents mixing an old membership with a new epoch.
// Static grants only lose members, so at most 32 increments are possible.
#[repr(C, align(4096))]
pub struct Control(AtomicU64);
const EPOCH: u64 = 1 << 32;
const PAIR: u32 = 0b11;
const _: () = assert!(core::mem::size_of::<Control>() == 4096
    && core::mem::align_of::<Control>() == 4096);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub members: u32,
    pub epoch: u32,
}

impl Snapshot {
    // Static regions never admit new members. A single survivor has no peer.
    pub fn closed(self) -> bool { self.members.count_ones() < 2 }
}

impl Control {
    pub const fn new(members: u32) -> Self {
        assert!(members.count_ones() >= 2);
        Self(AtomicU64::new(EPOCH | members as u64))
    }

    pub const fn pair() -> Self { Self::new(PAIR) }

    pub fn snapshot(&self) -> Snapshot {
        let word = self.0.load(Acquire);
        Snapshot { members: word as u32, epoch: (word >> 32) as u32 }
    }

    pub fn pair_live(&self) -> bool { self.snapshot() == (Snapshot { members: PAIR, epoch: 1 }) }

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
    let page = Control::new(0b111);
    std::thread::scope(|s| {
        for i in [0, 2, 0, 32, 2] { let p = &page; s.spawn(move || p.depart(i)); }
    });
    assert_eq!(page.0.load(Acquire), 3 * EPOCH | 2);
    assert!(page.snapshot().closed());
    assert!(!page.pair_live());
}

#[test]
fn a_departure_invalidates_the_snapshot_without_closing_surviving_peers() {
    let page = Control::new(0b111);
    let initial = page.snapshot();
    page.depart(2);
    let remaining = page.snapshot();
    assert_eq!(remaining, Snapshot { members: PAIR, epoch: initial.epoch + 1 });
    assert!(!remaining.closed());
    assert!(!page.pair_live()); // A three-party region cannot become a fresh pair.
    page.depart(2);
    assert_eq!(remaining, page.snapshot());
    page.depart(0);
    assert!(page.snapshot().closed());
    page.depart(1);
    assert_eq!(page.snapshot(), Snapshot { members: 0, epoch: 4 });
}
