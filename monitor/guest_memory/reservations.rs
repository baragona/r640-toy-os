// SPDX-License-Identifier: GPL-2.0-only
//! Unbacked address reservations. The low 4 GiB contain the image, heap,
//! IPC, and code views. Nothing here installs a guest PTE or an EPT grant.
use super::PAGE;

pub(super) const START: usize = super::guest_page_tables::SPARSE_START;
pub(super) const END: usize = 1 << 47; // lower canonical half with four-level paging
const ENOMEM: i32 = 12;
const EINVAL: i32 = 22;

#[derive(Clone, Copy)]
pub(super) struct AddressReservations([(usize, usize); 16]);

impl AddressReservations {
    pub(crate) const EMPTY: Self = Self([(0, 0); 16]);

    pub(crate) fn reserve(&mut self, hint: usize, size: usize) -> Result<usize, i32> {
        let size = size.checked_next_multiple_of(PAGE).filter(|&n| n != 0).ok_or(EINVAL)?;
        let last = END.checked_sub(size).ok_or(ENOMEM)?;
        let hint = hint.max(START) & !(PAGE - 1);
        for mut start in [hint, START] {
            for _ in 0..=self.0.len() {
                if start > last { break; }
                let end = start + size;
                if let Some(&(_, next)) = self.0.iter().find(|&&(a, b)| start < b && end > a) {
                    start = next;
                    continue;
                }
                *self.0.iter_mut().find(|range_entry| **range_entry == (0, 0)).ok_or(ENOMEM)? = (start, end);
                return Ok(start);
            }
        }
        Err(ENOMEM)
    }

    pub(crate) fn overlaps(&self, start: usize, end: usize) -> bool {
        self.0.iter().any(|&(a, b)| a < end && start < b)
    }

    // Remove demand permissions from every affected fragment. Work on a
    // copy so running out of split slots leaves the original grant intact.
    pub(crate) fn excluding(self, start: usize, end: usize) -> Result<Self, i32> {
        let mut next = self;
        for (a, b) in self.0 {
            let lo = start.max(a);
            let hi = end.min(b);
            if lo < hi { next.change(lo, hi - lo, None)?; }
        }
        Ok(next)
    }

    pub(crate) fn change(&mut self, start: usize, size: usize, prot: Option<u8>) -> Result<(), i32> {
        if start % PAGE != 0 || size == 0 { return Err(EINVAL); }
        let end = start.checked_add(size).and_then(|n| n.checked_next_multiple_of(PAGE))
            .filter(|&n| n <= END).ok_or(EINVAL)?;
        let index = self.0.iter().position(|&(a,b)| a <= start && end <= b).ok_or(ENOMEM)?;
        // Physical commitment needs a separate mapping. Never advertise access
        // to a range that has no backing.
        if let Some(p) = prot { return if p == 0 { Ok(()) } else { Err(ENOMEM) }; }
        let (a,b) = self.0[index];
        self.0[index] = match (a == start, b == end) {
            (true,true) => (0,0),
            (true,false) => (end,b),
            (false,true) => (a,start),
            (false,false) => {
                *self.0.iter_mut().find(|range_entry| **range_entry == (0,0)).ok_or(ENOMEM)? = (end,b);
                (a,start)
            }
        };
        Ok(())
    }
}

#[test]
fn sparse_ranges_do_not_overlap_or_wrap() {
    let mut ranges = AddressReservations::EMPTY;
    let size = 32usize << 30;
    let hint = START + 11 * size;
    assert_eq!(ranges.reserve(hint, size), Ok(hint));
    assert_eq!(ranges.reserve(hint, size), Ok(hint + size));
    assert_eq!(ranges.change(hint, PAGE, Some(3)), Err(ENOMEM));
    ranges.change(hint + PAGE, PAGE, None).unwrap();
    assert_eq!(ranges.change(hint, size, Some(0)), Err(ENOMEM));
    assert_eq!(ranges.reserve(hint, PAGE), Ok(hint + PAGE));
    assert_eq!(ranges.reserve(usize::MAX, PAGE), Ok(START));
    assert!(ranges.reserve(START, usize::MAX).is_err());
    assert!(ranges.change(START, usize::MAX, None).is_err());
}

#[test]
fn exhausted_split_keeps_original_reservation() {
    let mut ranges = AddressReservations::EMPTY;
    for _ in 0..ranges.0.len() { ranges.reserve(START, 3 * PAGE).unwrap(); }
    assert_eq!(ranges.change(START + PAGE, PAGE, None), Err(ENOMEM));
    assert_eq!(ranges.change(START, 3 * PAGE, None), Ok(()));
}
