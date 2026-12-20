// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
//! RpcEndpoints with an outstanding timed request, local to one service.
use core::sync::atomic::{AtomicUsize, Ordering::{Acquire, Relaxed, Release}};

const BITS: usize = usize::BITS as usize;
pub(crate) const fn words(count: usize) -> usize { count.div_ceil(BITS) }

pub(crate) struct TimedEndpoints<const WORDS: usize>([AtomicUsize; WORDS]);

impl<const WORDS: usize> TimedEndpoints<WORDS> {
    pub(crate) const fn new() -> Self { Self([const { AtomicUsize::new(0) }; WORDS]) }

    pub(crate) fn set(&self, endpoint_index: usize, enabled: bool) {
        let Some(word) = self.0.get(endpoint_index / BITS) else { return };
        let bit = 1usize << (endpoint_index % BITS);
        if enabled {
            word.fetch_or(bit, Release);
        } else if word.load(Relaxed) & bit != 0 {
            word.fetch_and(!bit, Relaxed);
        }
    }

    pub(crate) fn visit(&self, mut tick: impl FnMut(usize)) {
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
    let pending = TimedEndpoints::<{ words(BITS * 2 + 1) }>::new();
    let mut seen = Vec::new();
    for endpoint_index in [0, BITS - 1, BITS, BITS + 1, BITS * 2, usize::MAX] {
        pending.set(endpoint_index, true);
    }
    pending.set(BITS, false);
    pending.visit(|endpoint_index| seen.push(endpoint_index));
    assert_eq!(seen, [0, BITS - 1, BITS + 1, BITS * 2]);
    seen.clear();
    pending.set(0, false);
    pending.set(BITS, true);
    pending.visit(|endpoint_index| seen.push(endpoint_index));
    assert_eq!(seen, [BITS - 1, BITS, BITS + 1, BITS * 2]);
}
