// SPDX-License-Identifier: GPL-2.0-only
//! Process-owned, half-open byte ranges. A length of zero extends through EOF.
#![forbid(unsafe_code)]

#[derive(Clone, Copy)]
struct RecordLock {
    inode: u64,
    owner: usize,
    start: u64,
    end: u64,
    exclusive: bool,
}

impl RecordLock {
    fn overlaps(self, other: Self) -> bool {
        self.inode == other.inode && self.start < other.end && other.start < self.end
    }

    fn report(self, bytes: &mut [u8; 32]) {
        let length = if self.end == u64::MAX { 0 } else { self.end - self.start };
        bytes[..2].copy_from_slice(&i16::from(self.exclusive).to_ne_bytes());
        bytes[8..16].copy_from_slice(&self.start.to_ne_bytes());
        bytes[16..24].copy_from_slice(&length.to_ne_bytes());
        bytes[24..28].copy_from_slice(&(self.owner as u32 + 1).to_ne_bytes());
    }
}

// Shared storage budget across inodes. Exhaustion returns ENOLCK before any edit.
pub(super) struct RecordLocks<const N: usize>([Option<RecordLock>; N]);

impl<const N: usize> RecordLocks<N> {
    pub(super) const EMPTY: Self = Self([None; N]);

    #[cfg(any(test, linux_diagnostic))]
    pub(super) fn has_write_lock(&self, owner: usize, inode: u64) -> bool {
        self.0.iter().flatten().any(|r| r.owner == owner && r.inode == inode && r.exclusive)
    }

    pub(super) fn release(&mut self, owner: usize, inode: Option<u64>) {
        for entry in &mut self.0 {
            if entry.is_some_and(|r| r.owner == owner && inode.is_none_or(|i| i == r.inode)) {
                *entry = None;
            }
        }
    }

    pub(super) fn apply(&mut self, inode: u64, owner: usize, query: bool, bytes: &mut [u8; 32]) -> i64 {
        let kind = i16::from_ne_bytes([bytes[0], bytes[1]]);
        let start = i64::from_ne_bytes(bytes[8..16].try_into().unwrap());
        let len = i64::from_ne_bytes(bytes[16..24].try_into().unwrap());
        if bytes[2..4] != [0, 0] || !(0..=2).contains(&kind) || start < 0 || len < 0 {
            return -22;
        }
        let end = if len == 0 { u64::MAX } else if let Some(end) = start.checked_add(len) {
            end as u64
        } else { return -22 };
        let request = RecordLock { inode, owner, start: start as u64, end, exclusive: kind == 1 };
        if kind != 2 {
            let conflict = self.0.iter().flatten().filter(|r| {
                r.owner != owner && r.overlaps(request) && (request.exclusive || r.exclusive)
            }).min_by_key(|r| r.start);
            if let Some(other) = conflict {
                if !query { return -11; }
                other.report(bytes);
                return 0;
            }
        }
        if query {
            bytes[..2].copy_from_slice(&2i16.to_ne_bytes());
            return 0;
        }
        self.replace(request, kind == 2)
    }

    fn replace(&mut self, mut request: RecordLock, unlock: bool) -> i64 {
        // Build the replacement separately so even a split at capacity is atomic.
        let mut next = Self::EMPTY;
        let mut entries = next.0.iter_mut();
        let mut push = |r| entries.next().is_some_and(|entry| { *entry = Some(r); true });
        for &old in self.0.iter().flatten() {
            if old.owner != request.owner || old.inode != request.inode {
                if !push(old) { return -37; }
            } else if !unlock && old.exclusive == request.exclusive
                && old.start <= request.end && request.start <= old.end {
                request.start = request.start.min(old.start);
                request.end = request.end.max(old.end);
            } else if !old.overlaps(request) {
                if !push(old) { return -37; }
            } else {
                if old.start < request.start && !push(RecordLock { end: request.start, ..old }) { return -37; }
                if old.end > request.end && !push(RecordLock { start: request.end, ..old }) { return -37; }
            }
        }
        if !unlock && !push(request) { return -37; }
        *self = next;
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(owner: usize, start: u64, end: u64) -> RecordLock {
        RecordLock { inode: 7, owner, start, end, exclusive: true }
    }

    #[test]
    fn whole_file_locks_scale_with_the_handle_budget() {
        const HANDLES: usize = 192;
        let mut locks = RecordLocks::<HANDLES>::EMPTY;
        let mut exclusive = [0; 32];
        exclusive[..2].copy_from_slice(&1i16.to_ne_bytes());
        for inode in 1..=HANDLES as u64 {
            assert_eq!(locks.apply(inode, 0, false, &mut exclusive), 0);
        }
        assert_eq!(locks.apply(1, 1, false, &mut exclusive), -11);
        assert_eq!(locks.apply(0, 1, false, &mut exclusive), -37);
        locks.release(0, Some(1));
        assert_eq!(locks.apply(1, 1, false, &mut exclusive), 0);
        assert_eq!(locks.apply(2, 1, false, &mut exclusive), -11);
    }

    #[test]
    fn middle_unlock_splits_and_relocking_coalesces() {
        let mut locks = RecordLocks::<128>::EMPTY;
        assert_eq!(locks.replace(range(1, 5, 70), false), 0);
        assert_eq!(locks.replace(range(1, 8, 16), true), 0);
        let spans = |locks: &RecordLocks<128>| locks.0.iter().flatten()
            .map(|r| (r.start, r.end)).collect::<Vec<_>>();
        assert_eq!(spans(&locks), [(5, 8), (16, 70)]);
        assert_eq!(locks.replace(range(1, 8, 16), false), 0);
        assert_eq!(spans(&locks), [(5, 70)]);
    }

    #[test]
    fn exhausted_table_preserves_the_original_lock_on_split() {
        let mut locks = RecordLocks::<128>::EMPTY;
        for i in 0..locks.0.len() {
            locks.0[i] = Some(range(i, 5, 70));
        }
        assert_eq!(locks.replace(range(0, 8, 16), true), -37);
        assert!(locks.0.iter().all(|r| r.is_some_and(|r| r.start == 5 && r.end == 70)));
    }
}
