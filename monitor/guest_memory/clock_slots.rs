// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
//! Mailboxes with an outstanding timed request, local to one service.
use core::sync::atomic::{AtomicUsize, Ordering::{Acquire, Relaxed, Release}};

const BITS: usize = usize::BITS as usize;
pub const fn words(count: usize) -> usize { count.div_ceil(BITS) }

pub struct ClockSlots<const WORDS: usize>([AtomicUsize; WORDS]);

impl<const WORDS: usize> ClockSlots<WORDS> {
    pub const fn new() -> Self { Self([const { AtomicUsize::new(0) }; WORDS]) }

    pub fn set(&self, slot: usize, enabled: bool) {
        let Some(word) = self.0.get(slot / BITS) else { return };
        let bit = 1usize << (slot % BITS);
        if enabled {
            word.fetch_or(bit, Release);
        } else if word.load(Relaxed) & bit != 0 {
            word.fetch_and(!bit, Relaxed);
        }
    }

    pub fn visit(&self, mut tick: impl FnMut(usize)) {
        for (index, word) in self.0.iter().enumerate() {
            let mut pending = word.load(Acquire);
            while pending != 0 {
                tick(index * BITS + pending.trailing_zeros() as usize);
                pending &= pending - 1;
            }
        }
    }
}

#[test]
fn timers_in_different_words_do_not_alias() {
    let slots = ClockSlots::<{ words(BITS * 2 + 1) }>::new();
    let mut seen = Vec::new();
    for slot in [0, BITS - 1, BITS, BITS + 1, BITS * 2, usize::MAX] {
        slots.set(slot, true);
    }
    slots.set(BITS, false);
    slots.visit(|slot| seen.push(slot));
    assert_eq!(seen, [0, BITS - 1, BITS + 1, BITS * 2]);
    seen.clear();
    slots.set(0, false);
    slots.set(BITS, true);
    slots.visit(|slot| seen.push(slot));
    assert_eq!(seen, [BITS - 1, BITS, BITS + 1, BITS * 2]);
}
