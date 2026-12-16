// SPDX-License-Identifier: GPL-2.0-only
// Top-down search for the highest free run of pages, used by the guest heap allocator.
use core::ops::Range;

// Visit candidate runs from high to low, checking each from low to high.
// An occupied page rules out every lower candidate that still includes it.
pub(super) fn highest_run(pages: Range<usize>, count: usize, mut occupied: impl FnMut(usize) -> bool) -> Option<usize> {
    if count == 0 { return None; }
    let mut end = pages.end;
    loop {
        let start = end.checked_sub(count)?;
        if start < pages.start { return None; }
        match (start..end).find(|&i| occupied(i)) {
            Some(page) => end = page,
            None => return Some(start),
        }
    }
}

#[test]
fn every_small_heap_matches_a_top_down_search() {
    let pages = 3..13;
    for mask in 0..1usize << pages.len() {
        let occupied = |i: usize| mask & (1 << (i - pages.start)) != 0;
        for count in 1..=pages.len() + 1 {
            let expected = pages.clone().rev().find(|&start| {
                start + count <= pages.end && !(start..start + count).any(occupied)
            });
            assert_eq!(highest_run(pages.clone(), count, occupied), expected);
        }
    }
    assert_eq!(highest_run(pages, 0, |_| false), None);
    assert_eq!(highest_run(0..0, 1, |_| false), None);
}

#[test]
fn full_heap_takes_one_probe_per_candidate_block() {
    let mut probes = 0;
    assert_eq!(highest_run(0..4096, 128, |_| { probes += 1; true }), None);
    assert_eq!(probes, 32);
}
