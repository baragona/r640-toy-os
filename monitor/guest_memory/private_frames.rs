// SPDX-License-Identifier: GPL-2.0-only
//! Track every range exposed since the last stopped-image scrub.
#![forbid(unsafe_code)]

use core::{ops::Range, sync::atomic::AtomicU8};

pub(super) struct PrivateFrames<'a, const COUNT: usize, const BYTES: usize> {
    bytes: &'a mut [AtomicU8],
    // Keep None representable by a null slice pointer. A bool array gave
    // None a nonzero tag, forcing all zero-filled frames into the EFI file.
    exposed: [u8; COUNT],
}

impl<'a, const COUNT: usize, const BYTES: usize> PrivateFrames<'a, COUNT, BYTES> {
    pub(super) fn new(bytes: &'a mut [AtomicU8]) -> Option<Self> {
        if BYTES == 0 || bytes.len().div_ceil(BYTES) > COUNT { return None; }
        // Never assume newly supplied firmware memory was zeroed.
        Some(Self { bytes, exposed: [1; COUNT] })
    }

    // Even a read may yield a physical address for a writable EPT mapping.
    // The bank lock serializes exposure with stopped-image resets.
    pub(super) fn expose(&mut self, range: Range<usize>) -> Option<&[AtomicU8]> {
        let bytes = self.bytes.get(range.clone())?;
        if !bytes.is_empty() {
            self.exposed.get_mut(range.start / BYTES..range.end.div_ceil(BYTES))?.fill(1);
        }
        Some(bytes)
    }

    pub(super) fn transfer(&mut self, addr: usize, transfer: super::PageTransfer<'_>) -> Option<()> {
        let start = addr.checked_sub(super::MEMORY_BANK_BASE)?;
        self.expose(start..start.checked_add(super::PAGE)?)?;
        transfer.apply(self.bytes, addr)
    }

    // Clearing a partial range cannot make adjacent pages clean.
    pub(super) fn clear(&mut self, range: Range<usize>) -> Option<()> {
        super::clear_exclusive(self.bytes.get_mut(range)?);
        Some(())
    }

    // Caller has stopped all vCPUs and will revoke old translations before reentry.
    pub(super) fn reset(&mut self, end: usize, reset: super::MemoryReset) -> Option<()> {
        let length = self.bytes.len();
        let end = match reset {
            super::MemoryReset::Reclaim => length,
            super::MemoryReset::Exec => end,
        };
        for (i, chunk) in self.bytes.get_mut(..end)?.chunks_mut(BYTES).enumerate() {
            if self.exposed[i] != 0 || matches!(reset, super::MemoryReset::Reclaim) {
                super::clear_exclusive(chunk);
                self.exposed[i] = u8::from(chunk.len() < BYTES && end < length);
            }
        }
        Some(())
    }
}

#[test]
fn stopped_reset_tracks_boundaries_and_reclaim_clears_every_frame() {
    use super::MemoryReset::{Exec, Reclaim};
    use core::sync::atomic::Ordering::Relaxed;
    let mut bytes = [const { AtomicU8::new(9) }; 23];
    assert!(PrivateFrames::<2, 8>::new(&mut bytes).is_none());
    let mut frames = PrivateFrames::<3, 8>::new(&mut bytes).unwrap();
    frames.reset(23, Exec).unwrap();
    assert_eq!(frames.exposed, [0; 3]);
    assert!(frames.expose(0..24).is_none());
    for b in frames.expose(7..16).unwrap() { b.store(1, Relaxed); }
    assert_eq!(frames.exposed, [1, 1, 0]);
    frames.clear(8..9).unwrap();
    frames.reset(12, Exec).unwrap();
    assert_eq!(frames.exposed, [0, 1, 0]);
    assert_eq!(frames.bytes[15].load(Relaxed), 1);
    frames.reset(23, Exec).unwrap();
    assert!(frames.bytes.iter().all(|v| v.load(Relaxed) == 0));
    // Simulate a missed exposure. Reclaim must ignore bookkeeping.
    frames.bytes[22].store(2, Relaxed);
    frames.reset(0, Reclaim).unwrap();
    assert!(frames.bytes.iter().all(|v| v.load(Relaxed) == 0));
}

#[test]
fn selective_resets_match_full_clears_across_reuse() {
    use super::MemoryReset::{Exec, Reclaim};
    use core::sync::atomic::Ordering::Relaxed;
    let mut bytes = [const { AtomicU8::new(17) }; 131];
    let mut expected = [17u8; 131];
    let mut frames = PrivateFrames::<9, 16>::new(&mut bytes).unwrap();
    let mut seed = 0xf3ba_6c51u32;
    let mut next = || {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        (seed >> 8) as usize
    };
    for _ in 0..4096 {
        let end = next() % (expected.len() + 1);
        let start = next() % (end + 1);
        match next() % 16 {
            0 => {
                frames.reset(end, Reclaim).unwrap();
                expected.fill(0);
            }
            1..=4 => {
                frames.reset(end, Exec).unwrap();
                expected[..end].fill(0);
            }
            5 => {
                frames.clear(start..end).unwrap();
                expected[start..end].fill(0);
            }
            _ => {
                let value = next() as u8;
                for b in frames.expose(start..end).unwrap() { b.store(value, Relaxed); }
                expected[start..end].fill(value);
            }
        }
        assert!(frames.bytes.iter().zip(expected).all(|(b, v)| b.load(Relaxed) == v));
    }
}

#[test]
fn stopped_page_copy_marks_the_destination_for_exec() {
    use super::{MemoryReset, PageTransfer, MEMORY_BANK_BASE, PAGE};
    let mut bytes = [const { AtomicU8::new(0) }; 2 * PAGE];
    let mut frames = PrivateFrames::<2, PAGE>::new(&mut bytes).unwrap();
    frames.reset(2 * PAGE, MemoryReset::Exec).unwrap();
    frames.transfer(MEMORY_BANK_BASE + PAGE, PageTransfer::Write(&[1; PAGE])).unwrap();
    assert_eq!(frames.exposed, [0, 1]);
    frames.reset(2 * PAGE, MemoryReset::Exec).unwrap();
    let mut out = [1; PAGE];
    frames.transfer(MEMORY_BANK_BASE + PAGE, PageTransfer::Read(&mut out)).unwrap();
    assert_eq!(out, [0; PAGE]);
}

#[test]
fn discard_preserves_neighbors_and_future_scrub_obligations() {
    use super::{MemoryReset::Exec, PAGE};
    use core::sync::atomic::Ordering::Relaxed;
    let mut bytes = [const { AtomicU8::new(0) }; PAGE * 3];
    let mut frames = PrivateFrames::<1, { PAGE * 3 }>::new(&mut bytes).unwrap();
    for byte in frames.expose(0..3 * PAGE).unwrap() {
        byte.store(7, Relaxed);
    }
    assert!(frames.clear(PAGE..3 * PAGE + 1).is_none());
    assert!(frames.bytes.iter().all(|b| b.load(Relaxed) == 7));
    frames.clear(PAGE..2 * PAGE).unwrap();
    for (page, expected) in frames.bytes.chunks_exact(PAGE).zip([7, 0, 7]) {
        assert!(page.iter().all(|b| b.load(Relaxed) == expected));
    }
    frames.reset(3 * PAGE, Exec).unwrap();
    assert!(frames.bytes.iter().all(|b| b.load(Relaxed) == 0));
}
