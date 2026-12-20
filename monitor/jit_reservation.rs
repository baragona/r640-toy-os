#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// JIT reservation policy: a large reserved JIT range where only the first 2 MiB is backed.
// One executable code-range reservation. Only its first two MiB have physical backing.
// Remaining addresses stay non-present, including the alignment tail that
// the runtime releases immediately after reserving the range.
pub(crate) const BASE: usize = 256 << 20;
pub(crate) const BACKED: usize = 2 << 20;
pub(crate) const MAX_RESERVATION: usize = toy_linux_abi::guest_page_tables::SPARSE_START - BASE;
pub(crate) const PAGE: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PageState {
    Uncommitted,
    Data,
    Staging,
    Executable,
}

impl PageState {
    // Permission requests from the runtime can prepare storage for code.
    // Publication requires a separate instruction-fetch transition.
    pub(crate) fn prepare(protection: u64) -> Option<Self> {
        match protection {
            0 => Some(Self::Uncommitted),
            3 => Some(Self::Data),
            7 => Some(Self::Staging),
            _ => None,
        }
    }

    pub(crate) fn publish(self) -> Option<Self> {
        (self == Self::Staging).then_some(Self::Executable)
    }

    pub(crate) fn reopen(self) -> Option<Self> {
        (self == Self::Executable).then_some(Self::Staging)
    }
}

pub(crate) fn backed_pages(address: usize, len: usize) -> Option<core::ops::Range<usize>> {
    let offset = address.checked_sub(BASE)?;
    if offset % PAGE != 0 || len == 0 {
        return None;
    }
    let end = offset.checked_add(len.checked_next_multiple_of(PAGE)?)?;
    (end <= BACKED).then_some(offset / PAGE..end / PAGE)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_staging_can_be_published() {
        for state in [
            PageState::Uncommitted,
            PageState::Data,
            PageState::Executable,
        ] {
            assert_eq!(state.publish(), None);
        }
        assert_eq!(PageState::prepare(7), Some(PageState::Staging));
        assert_eq!(PageState::Staging.publish(), Some(PageState::Executable));
        assert_eq!(PageState::Executable.reopen(), Some(PageState::Staging));
    }
    #[test]
    fn ranges_stay_in_the_backed_prefix() {
        assert_eq!(backed_pages(BASE, 1), Some(0..1));
        assert_eq!(backed_pages(BASE + BACKED - PAGE, PAGE), Some(511..512));
        for (addr, len) in [
            (BASE - 1, PAGE),
            (BASE + 1, PAGE),
            (BASE + BACKED, 1),
            (BASE, usize::MAX),
            (BASE, 0),
        ] {
            assert_eq!(backed_pages(addr, len), None);
        }
    }
}
