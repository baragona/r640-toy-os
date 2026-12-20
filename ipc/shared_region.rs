// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Membership/generation control word for shared regions and broadcast byte_rings;
// the monitor records departures so survivors stop waiting on them.
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering::{Acquire, AcqRel}};
#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering::{Acquire, AcqRel}};

// One atomic snapshot prevents mixing an old membership with a new generation.
// Only original two-party grants can be renewed. Remember the original
// membership so a shrinking broadcast never becomes a duplex stream.
// Loom models ordering only. Its coroutine stack cannot hold page-aligned values.
#[cfg_attr(not(loom), repr(C, align(4096)))]
pub struct RegionControl(AtomicU64, u32);
const GENERATION_STEP: u64 = 1 << 32;
const PAIR: u32 = 0b11;
#[cfg(not(loom))]
const _: () = assert!(core::mem::size_of::<RegionControl>() == 4096
    && core::mem::align_of::<RegionControl>() == 4096);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegionSnapshot {
    pub members: u32,
    pub generation: u32,
}

impl RegionSnapshot {
    // Static regions never admit new members. A single survivor has no peer.
    pub fn closed(self) -> bool { self.members.count_ones() < 2 }
}

impl RegionControl {
    #[cfg(not(loom))]
    pub const fn new(members: u32) -> Self {
        assert!(members.count_ones() >= 2);
        Self(AtomicU64::new(GENERATION_STEP | members as u64), members)
    }

    #[cfg(loom)]
    pub fn new(members: u32) -> Self { Self(AtomicU64::new(GENERATION_STEP | members as u64), members) }

    #[cfg(not(loom))]
    pub const fn pair() -> Self { Self::new(PAIR) }

    pub fn snapshot(&self) -> RegionSnapshot {
        let word = self.0.load(Acquire);
        RegionSnapshot { members: word as u32, generation: (word >> 32) as u32 }
    }

    pub fn pair_generation(&self) -> Option<u32> {
        let state = self.snapshot();
        (self.1 == PAIR && state.members == PAIR).then_some(state.generation)
    }

    pub fn pair_live(&self) -> bool { self.pair_generation().is_some() }

    /// Manager only, after both address spaces are withdrawn and all pages
    /// scrubbed. Leave room for two more departures without wrapping.
    #[cfg(not(target_os = "none"))]
    pub fn renew_pair(&self, retired: RegionSnapshot) -> Option<()> {
        if self.1 != PAIR || retired.members != 0 { return None; }
        retired.generation.checked_add(3)?;
        let old = u64::from(retired.generation) << 32;
        let new = (old + GENERATION_STEP) | u64::from(PAIR);
        self.0.compare_exchange(old, new, AcqRel, Acquire).ok().map(|_| ())
    }

    // Monitor only. Simultaneous exits may arrive on different cores.
    pub fn depart(&self, member: u32) {
        let Some(bit) = 1u32.checked_shl(member) else { return };
        let _ = self.0.fetch_update(AcqRel, Acquire, |old| {
            (old & bit as u64 != 0).then(|| (old & !(bit as u64)) + GENERATION_STEP)
        });
    }
}

// Static broadcast grants number the writer 0 and readers 1..=N.
// Storage stays pinned for the lifetime of the borrowed byte ring. A departure
// racing publication can delay this attempt, never the next one.
impl<const N: usize> super::byte_ring::RingWriter<'_, N> {
    #[allow(dead_code)]
    pub fn broadcast(&self, control: &RegionControl, src: &[u8])
        -> Result<Option<usize>, super::byte_ring::InvalidRingPosition>
    {
        let state = control.snapshot();
        if state.closed() || state.members & 1 == 0 { return Ok(None); }
        let readers = state.members >> 1;
        if N > 31 || readers >> N != 0 { return Err(super::byte_ring::InvalidRingPosition); }
        // A detached reader contributes zero backlog. Only this producer
        // advances the published position, so it stays fixed throughout the space calculation.
        let active = core::array::from_fn(|i| {
            if readers & (1 << i) == 0 { self.published } else { self.readers[i] }
        });
        let byte_ring = Self { bytes: self.bytes, published: self.published, readers: active };
        // Membership only shrinks. Retry with fresh positions if a reader
        // departed during staging, unless the writer or last reader left.
        let result = byte_ring.write_checked(src, || control.snapshot() == state);
        if let Ok(Some(_)) = result { return result; }
        // A position may already be retired by the time space() samples it.
        // Only report a malformed position against the same membership.
        let current = control.snapshot();
        if current == state { return result; }
        Ok((!current.closed() && current.members & 1 != 0).then_some(0))
    }
}

#[cfg(not(loom))]
#[test]
fn broadcast_detaches_only_departed_readers() {
    use core::sync::atomic::{AtomicU32, AtomicU8, Ordering::Relaxed};
    let control = RegionControl::new(0b1111);
    let bytes = [const { AtomicU8::new(0) }; 3];
    let published = AtomicU32::new(0);
    let positions = [const { AtomicU32::new(0) }; 3];
    let tx = super::byte_ring::RingWriter { bytes: &bytes, published: &published, readers: positions.each_ref() };
    assert_eq!(tx.broadcast(&control, b"abc"), Ok(Some(3)));
    positions[0].store(3, Relaxed);
    positions[2].store(1, Relaxed);
    assert_eq!(tx.broadcast(&control, b"x"), Ok(Some(0)));
    positions[1].store(u32::MAX, Relaxed);
    assert_eq!(tx.broadcast(&control, b"x"), Err(super::byte_ring::InvalidRingPosition));
    control.depart(2);
    assert_eq!(tx.broadcast(&control, b"xy"), Ok(Some(1)));
    assert_eq!(bytes.each_ref().map(|b| b.load(Relaxed)), *b"xbc");
    control.depart(0);
    assert!(!control.snapshot().closed());
    assert_eq!(tx.broadcast(&control, b"y"), Ok(None));
    assert_eq!(published.load(Relaxed), 4);
}

#[cfg(not(loom))]
#[test]
fn concurrent_departures_change_generation_once_per_member() {
    let page = RegionControl::new(0b111);
    std::thread::scope(|s| {
        for i in [0, 2, 0, 32, 2] { let p = &page; s.spawn(move || p.depart(i)); }
    });
    assert_eq!(page.0.load(Acquire), 3 * GENERATION_STEP | 2);
    assert!(page.snapshot().closed());
    assert!(!page.pair_live());
}

#[cfg(not(loom))]
#[test]
fn a_departure_invalidates_the_snapshot_without_closing_surviving_peers() {
    let page = RegionControl::new(0b111);
    let initial = page.snapshot();
    page.depart(2);
    let remaining = page.snapshot();
    assert_eq!(remaining, RegionSnapshot { members: PAIR, generation: initial.generation + 1 });
    assert!(!remaining.closed());
    assert!(!page.pair_live()); // A three-party region cannot become a fresh pair.
    page.depart(2);
    assert_eq!(remaining, page.snapshot());
    page.depart(0);
    assert!(page.snapshot().closed());
    page.depart(1);
    assert_eq!(page.snapshot(), RegionSnapshot { members: 0, generation: 4 });
}

// Membership only shrinks. A different reader leaving cannot invalidate
// this copy. The grant supplies the reader number and its private position.
impl super::byte_ring::RingReader<'_> {
    #[allow(dead_code)]
    pub fn receive_broadcast(&self, control: &RegionControl, member: u32, dst: &mut [u8])
        -> Result<Option<usize>, super::byte_ring::InvalidRingPosition>
    {
        if !(1..32).contains(&member) { return Err(super::byte_ring::InvalidRingPosition); }
        let required = 1 | (1 << member);
        self.read_checked(dst, false, || control.snapshot().members & required == required)
    }
}

#[cfg(not(loom))]
#[test]
fn retired_endpoints_cannot_drain_a_queued_record() {
    use core::sync::atomic::{AtomicU8, AtomicU32};
    use super::byte_ring::{RingReader, RingWriter};
    for member in [0, 1] {
        let control = RegionControl::new(0b111);
        let bytes = [AtomicU8::new(0)];
        let published = AtomicU32::new(u32::MAX);
        let positions = [AtomicU32::new(u32::MAX), AtomicU32::new(u32::MAX)];
        let tx = RingWriter { bytes: &bytes, published: &published, readers: positions.each_ref() };
        assert_eq!(tx.broadcast(&control, &[42]), Ok(Some(1)));
        control.depart(member);
        let mut out = [99];
        let rx = RingReader { bytes: &bytes, published: &published, acknowledged: &positions[0] };
        assert_eq!(rx.receive_broadcast(&control, 1, &mut out), Ok(None));
        assert_eq!(out, [99]);
        assert_eq!(positions[0].load(Acquire), u32::MAX);
        let other = RingReader { acknowledged: &positions[1], ..rx };
        let live = member != 0;
        assert_eq!(other.receive_broadcast(&control, 2, &mut out), Ok(live.then_some(1)));
        assert_eq!(out, [if live { 42 } else { 99 }]);
    }
}

#[cfg(all(test, not(loom)))]
#[test]
fn renewal_requires_the_current_empty_pair_and_space_for_both_departures() {
    let pair = RegionControl::pair();
    pair.depart(0);
    assert_eq!(pair.renew_pair(pair.snapshot()), None);
    pair.depart(1);
    let retired = pair.snapshot();
    pair.renew_pair(retired).unwrap();
    assert_eq!(pair.pair_generation(), Some(retired.generation + 1));
    pair.depart(1);
    pair.depart(0);
    assert_eq!(pair.renew_pair(retired), None);
    let broadcast = RegionControl::new(7);
    for member in 0..3 { broadcast.depart(member); }
    assert_eq!(broadcast.renew_pair(broadcast.snapshot()), None);
    let exhausted = RegionControl(AtomicU64::new(u64::from(u32::MAX - 2) << 32), PAIR);
    assert_eq!(exhausted.renew_pair(exhausted.snapshot()), None);
}
