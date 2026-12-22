// SPDX-License-Identifier: GPL-2.0-only
// Tmpfs file storage: a block allocator for file contents, with allocator links kept out of pages that can be granted to clients.
#![forbid(unsafe_code)]

// Each allocated block belongs to one inode. Holes consume no blocks.
pub(crate) const BLOCK: usize = if cfg!(large_tmpfs) { 4096 } else { 512 };
#[cfg(large_tmpfs)]
const _: () = assert!(core::mem::size_of::<TmpfsStorage<1>>() == 4112);
use crate::shared_memory_mappings::guest_memory_layout::{FILE_PAGES, SOCKET_ENDPOINTS};
const PENDING: usize = if FILE_PAGES == 0 { 0 } else { SOCKET_ENDPOINTS };
const NONE: usize = usize::MAX;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering::Relaxed};
#[repr(C)]
struct BlockLink {
    logical: AtomicUsize,
    next: AtomicUsize,
}
// Keep every link out of the page-aligned payload region. The monitor
// may grant a client access to payload pages, never the allocator links.
#[repr(C)]
pub(crate) struct TmpfsStorage<const N: usize> {
    bytes: [[AtomicU8; BLOCK]; N],
    links: [BlockLink; N],
}
impl<const N: usize> TmpfsStorage<N> {
    pub(crate) const fn empty() -> Self {
        Self {
            bytes: [const { [const { AtomicU8::new(0) }; BLOCK] }; N],
            links: [const { BlockLink { logical: AtomicUsize::new(0), next: AtomicUsize::new(0) } }; N],
        }
    }
}

// Only consult outstanding replies once a complete run is available.
// The service owns these ranges and cannot modify them during the scan.
fn first_free_run(
    capacity: usize,
    pages: usize,
    pending: &[core::ops::Range<usize>],
    busy: impl Fn(usize) -> bool,
) -> Option<usize> {
    let mut start = 0;
    for i in 0..capacity {
        if i < start { continue; }
        if busy(i) {
            start = i + 1;
        } else if i + 1 - start == pages {
            // Every candidate starting before the last overlap ends would
            // include a reserved page. Keep the already checked free suffix.
            let overlap = pending.iter().filter(|r| r.start <= i && start < r.end && !r.is_empty());
            match overlap.map(|r| r.end).max() {
                Some(end) => start = end,
                None => return Some(start),
            }
        }
    }
    None
}

// The service guest is single-threaded. Its fixed block pool lives in private
// zero-filled RAM, so building the socket service never copies it on the stack.
pub(crate) struct TmpfsBlocks<const N: usize> {
    data: super::FileBacking<TmpfsStorage<N>>,
    // Reserve reply pages until the monitor acknowledges pinning or rejection.
    pending: [core::ops::Range<usize>; PENDING],
    // Released blocks reuse their inode link until the next allocation.
    released: usize,
    unused: usize,
    capacity: usize,
    available: usize,
    modification_ns: u64,
}
impl<const N: usize> TmpfsBlocks<N> {
    pub(crate) fn new(data: super::FileBacking<TmpfsStorage<N>>) -> Self {
        let reserved = Self::RESERVED;
        let capacity = N - reserved;
        Self { data, modification_ns: 0, pending: [const { 0..0 }; PENDING],
            released: NONE, unused: reserved, capacity, available: capacity }
    }
    // Apply once before the first allocation. Runtime pools are private
    // and have no separately mapped file pages.
    pub(crate) fn limit_pages(&mut self, pages: u64) -> Option<()> {
        let blocks = usize::try_from(pages).ok()?.checked_mul(4096 / BLOCK)?;
        if Self::RESERVED != 0 || self.unused != 0 || blocks > self.available { return None; }
        self.capacity = blocks;
        self.available = blocks;
        Some(())
    }
    pub(crate) fn space(&self) -> (usize, usize) {
        (self.capacity, self.available)
    }
    const RESERVED: usize = if BLOCK == 4096 && N > FILE_PAGES { FILE_PAGES } else { 0 };
    pub(crate) fn sample_clock(&mut self, wall_ms: u64) {
        if let Some(ns) = wall_ms.checked_mul(1_000_000) {
            self.modification_ns = self.modification_ns.max(ns);
        }
    }
    pub(crate) fn release_replies(&mut self, acknowledged: impl Fn(usize) -> bool) {
        for (endpoint, range) in self.pending.iter_mut().enumerate() {
            if range.start < range.end && acknowledged(endpoint) { *range = 0..0; }
        }
    }
    fn free_run(&self, pages: usize, pinned: impl Fn(usize) -> bool) -> Option<usize> {
        first_free_run(Self::RESERVED, pages, &self.pending, |i| {
            self.data.links[i].next.load(Relaxed) != 0 || pinned(i)
        })
    }
    // An open file may outlive every mapping of it. Under mapping pressure
    // move just the overlapping, idle files back to ordinary tmpfs blocks.
    // Check whole files before copying anything, including pins outside the
    // requested window. A pending reply can still introduce a new pin.
    pub(crate) fn reclaim_window(
        &mut self,
        files: &mut [TemporaryFile],
        len: usize,
        pinned: impl Fn(usize) -> bool,
    ) -> Option<()> {
        let pages = len.div_ceil(BLOCK);
        if pages == 0 || pages > Self::RESERVED { return None; }
        let mut skip = 0;
        loop {
            let first = first_free_run(Self::RESERVED, pages, &self.pending, |i| i < skip || pinned(i))?;
            let end = first.checked_add(pages)?;
            let overlaps = |file: &TemporaryFile| {
                let last = file.head.saturating_add(file.length.div_ceil(BLOCK));
                (file.head < end && first < last).then_some(file.head..last)
            };
            let mut remaining = self.available;
            let mut earliest_end = Self::RESERVED;
            for range in files.iter().filter_map(overlaps) {
                let pending = self.pending.iter().any(|r| !r.is_empty() && r.start < range.end && range.start < r.end);
                if pending || range.clone().any(&pinned) {
                    skip = range.end;
                    break;
                }
                // Directory order need not match page order. A cheaper
                // candidate can begin as soon as the first file ends.
                earliest_end = earliest_end.min(range.end);
                let Some(left) = remaining.checked_sub(range.len()) else {
                    skip = earliest_end;
                    break;
                };
                remaining = left;
            }
            if skip > first { continue; }
            for file in files.iter_mut() {
                if let Some(range) = overlaps(file) {
                    file.demote(self, range.end, range.len(), 0).ok()?;
                }
            }
            return Some(());
        }
    }

    fn initialize_run(&mut self, first: usize, start: usize, end: usize) {
        for i in start..end {
            for byte in &self.data.bytes[i] { byte.store(0, Relaxed); }
            self.data.links[i].logical.store(i - first, Relaxed);
            let next = if i + 1 == end { NONE } else { i + 1 };
            self.data.links[i].next.store(next, Relaxed);
        }
    }

    // Existing mappings must keep their original physical pages. Claim the
    // whole suffix only if no file, mapping or pending reply uses it.
    fn extend_run(&mut self, first: usize, start: usize, end: usize,
        pinned: impl Fn(usize) -> bool) -> Result<(), i64> {
        if end > Self::RESERVED
            || self.pending.iter().any(|r| !r.is_empty() && r.start < end && start < r.end)
            || (start..end).any(|i| self.data.links.get(i).is_none_or(|link| link.next.load(Relaxed) != 0) || pinned(i))
        {
            return Err(-16);
        }
        self.initialize_run(first, start, end);
        let last = self.data.links.get(start.saturating_sub(1)).ok_or(-27)?;
        last.next.store(start, Relaxed);
        Ok(())
    }

    // reserve checks the entire operation against available before taking blocks.
    fn take(&mut self, logical: usize, next: usize) -> usize {
        let index = if self.released != NONE {
            let index = self.released;
            self.released = self.data.links[index].next.load(Relaxed);
            index
        } else {
            let index = self.unused;
            self.unused += 1;
            index
        };
        self.available -= 1;
        self.data.links[index].logical.store(logical, Relaxed);
        self.data.links[index].next.store(next, Relaxed);
        for byte in &self.data.bytes[index] { byte.store(0, Relaxed); }
        index
    }
    // Both allocation paths zero the destination. Never copy the writable
    // padding beyond EOF from a formerly shared mapping into a growing file.
    fn copy_block(&self, source: usize, dest: usize, count: usize) {
        for (dst, src) in self.data.bytes[dest].iter().zip(&self.data.bytes[source]).take(count) {
            dst.store(src.load(Relaxed), Relaxed);
        }
    }
    fn release(&mut self, index: usize) -> usize {
        if index < Self::RESERVED {
            return self.data.links[index].next.swap(0, Relaxed);
        }
        self.available += 1;
        let next = self.data.links[index].next.swap(self.released, Relaxed);
        self.released = index;
        next
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FifoState {
    Closed,
    Open(usize),
}

pub(crate) enum AllocationMode {
    Reserve,
    PunchHoleKeepSize,
    ZeroRange,
}

pub(crate) struct TemporaryFile {
    name: [u8; super::FILE_PATH_BYTES],
    name_len: usize,
    deleted: bool,
    pub mode: u32,
    pub symlink: bool,
    pub fifo: Option<FifoState>,
    head: usize,
    cursor: usize,
    length: usize,
    pub modified: [i64; 2],
}
impl TemporaryFile {
    pub(crate) fn directory_type(&self) -> u8 {
        if self.symlink { 10 } else if self.fifo.is_some() { 1 } else { 8 }
    }

    pub(crate) const fn empty() -> Self {
        Self { name: [0; super::FILE_PATH_BYTES], name_len: 0, deleted: false, mode: 0, symlink: false, fifo: None, head: NONE, cursor: NONE, length: 0, modified: [0; 2] }
    }
    pub(crate) fn create<const N: usize>(&mut self, pool: &mut TmpfsBlocks<N>, name: &[u8], mode: u32) -> Result<(), i64> {
        if name.is_empty() || name.len() > self.name.len() { return Err(-36); }
        self.clear_contents(pool);
        *self = Self::empty();
        self.name[..name.len()].copy_from_slice(name);
        self.name_len = name.len();
        self.mode = mode;
        self.touch(pool);
        Ok(())
    }
    pub(crate) fn name(&self) -> &[u8] {
        if self.deleted { b"" } else { &self.name[..self.name_len] }
    }
    // Keep the label for /proc without ever publishing a directory entry.
    pub(crate) fn label_memfd(&mut self, name: &[u8]) -> Result<(), i64> {
        const PREFIX: &[u8] = b"/memfd:";
        let (prefix, rest) = self.name.split_at_mut(PREFIX.len());
        rest.get_mut(..name.len()).ok_or(-22)?.copy_from_slice(name);
        prefix.copy_from_slice(PREFIX);
        self.name_len = PREFIX.len().saturating_add(name.len());
        self.unlink();
        Ok(())
    }
    pub(crate) fn proc_link(&self) -> Option<(&[u8], bool)> {
        (self.name_len != 0).then_some((&self.name[..self.name_len], self.deleted))
    }
    pub(crate) fn rebase(&mut self, source: &[u8], dest: &[u8], apply: bool) -> bool {
        self.deleted || super::rebase(&mut self.name, &mut self.name_len, source, dest, apply)
    }
    pub(crate) fn rename(&mut self, name: &[u8]) -> Result<(), i64> {
        let dest = self.name.get_mut(..name.len()).ok_or(-36)?;
        dest.copy_from_slice(name);
        self.name_len = name.len();
        Ok(())
    }
    pub(crate) fn unlink(&mut self) { self.deleted = true; }
    // Keep successive edits distinct within one coarse clock tick. An
    // explicit utimensat on this file must not advance other files' clocks.
    fn touch<const N: usize>(&mut self, pool: &mut TmpfsBlocks<N>) {
        let stamp = |ns: u64| [(ns / 1_000_000_000) as i64, (ns % 1_000_000_000) as i64];
        if self.modified == stamp(pool.modification_ns) {
            pool.modification_ns = pool.modification_ns.saturating_add(1);
        }
        self.modified = stamp(pool.modification_ns);
        pool.modification_ns = pool.modification_ns.saturating_add(1);
    }
    pub(crate) fn clear_contents<const N: usize>(&mut self, pool: &mut TmpfsBlocks<N>) {
        self.release_from(pool, 0);
        if self.length != 0 { self.touch(pool); }
        self.length = 0;
    }
    // Links are ordered by logical block number, so truncation drops a suffix.
    fn release_from<const N: usize>(&mut self, pool: &mut TmpfsBlocks<N>, first: usize) {
        self.cursor = NONE;
        let mut index = self.head;
        let mut previous = NONE;
        while index != NONE && pool.data.links[index].logical.load(Relaxed) < first {
            previous = index;
            index = pool.data.links[index].next.load(Relaxed);
        }
        if previous == NONE { self.head = NONE; } else { pool.data.links[previous].next.store(NONE, Relaxed); }
        while index != NONE {
            index = pool.release(index);
        }
    }
    // A pending reply reserves the copy until the monitor pins it. The
    // source stays on its original blocks and can still grow or shrink.
    pub(crate) fn snapshot<const N: usize>(&mut self, pool: &mut TmpfsBlocks<N>, endpoint_index: usize, len: usize,
        pinned: impl Fn(usize) -> bool) -> Result<usize, i64> {
        if self.fifo.is_some() || len == 0 || len > self.length || endpoint_index >= PENDING { return Err(-22); }
        let pages = len.div_ceil(BLOCK);
        let first = pool.free_run(pages, pinned).ok_or(-12)?;
        for page in 0..pages {
            let mut bytes = [0; BLOCK];
            let count = (len - page * BLOCK).min(BLOCK);
            if self.read(pool, page * BLOCK, &mut bytes[..count]) != count { return Err(-5); }
            for (dst, byte) in pool.data.bytes[first + page].iter().zip(bytes) {
                dst.store(byte, Relaxed);
            }
        }
        pool.pending[endpoint_index] = first..first + pages;
        Ok(first)
    }
    // Promote whole files only. A name may remain visible so another
    // process can open and map the same inode. Once mapped,
    // the descriptor and the mapping access the same contiguous blocks.
    pub(crate) fn map<const N: usize>(&mut self, pool: &mut TmpfsBlocks<N>, endpoint_index: usize, len: usize,
        pinned: impl Fn(usize) -> bool) -> Result<usize, i64> {
        if self.fifo.is_some() || self.length != len || len == 0
            || endpoint_index >= PENDING { return Err(-22); }
        let pages = len.div_ceil(BLOCK);
        if self.head >= TmpfsBlocks::<N>::RESERVED {
            let first = pool.free_run(pages, pinned).ok_or(-12)?;
            pool.initialize_run(first, first, first + pages);
            // Preserve any preallocated or written blocks and leave holes zero.
            let mut source = self.head;
            while source != NONE {
                let dest = first + pool.data.links[source].logical.load(Relaxed);
                pool.copy_block(source, dest, BLOCK);
                source = pool.release(source);
            }
            self.cursor = NONE;
            self.head = first;
        }
        pool.pending[endpoint_index] = self.head..self.head + pages;
        Ok(self.head)
    }
    // A promotion survives the final unmap. Only the monitor's pins and
    // replies awaiting delivery prevent the service from reclaiming it.
    fn prepare_resize<const N: usize>(&mut self, pool: &mut TmpfsBlocks<N>, length: usize,
        additional: usize, pinned: impl Fn(usize) -> bool) -> Result<(), i64> {
        if self.head >= TmpfsBlocks::<N>::RESERVED || length == self.length { return Ok(()); }
        let pages = self.length.div_ceil(BLOCK);
        let end = self.head.checked_add(pages).ok_or(-27)?;
        let new_pages = length.div_ceil(BLOCK);
        if new_pages != pages {
            // A reply in flight still describes the original range.
            if pool.pending.iter().any(|r| !r.is_empty() && r.start < end && self.head < r.end) {
                return Err(-16);
            }
            let new_end = self.head.checked_add(new_pages).ok_or(-27)?;
            if new_pages < pages {
                // Only the discarded suffix needs to be unpinned.
                return if (new_end..end).any(pinned) { Err(-16) } else { Ok(()) };
            }
            if !(self.head..end).any(&pinned) {
                return self.demote(pool, end, pages, additional);
            }
            pool.extend_run(self.head, end, new_end, pinned)?;
        }
        // Never expose padding written through an alias as new file data.
        if length > self.length && !self.length.is_multiple_of(BLOCK) {
            let page = pool.data.bytes.get(end.saturating_sub(1)).ok_or(-27)?;
            for byte in page.iter().skip(self.length % BLOCK).take(length.saturating_sub(self.length)) {
                byte.store(0, Relaxed);
            }
        }
        Ok(())
    }

    fn demote<const N: usize>(&mut self, pool: &mut TmpfsBlocks<N>, end: usize,
        pages: usize, additional: usize) -> Result<(), i64> {
        if pages.saturating_add(additional) > pool.available { return Err(-28); }
        let mut head = NONE;
        for (logical, source) in (self.head..end).enumerate().rev() {
            head = pool.take(logical, head);
            let remaining = self.length.saturating_sub(logical.saturating_mul(BLOCK));
            pool.copy_block(source, head, remaining);
            pool.release(source);
        }
        self.head = head;
        self.cursor = NONE;
        Ok(())
    }
    pub(crate) fn resize<const N: usize>(&mut self, pool: &mut TmpfsBlocks<N>, length: usize) -> Result<(), i64> {
        self.resize_with_pins(pool, length, super::is_file_page_mapped)
    }

    fn resize_with_pins<const N: usize>(&mut self, pool: &mut TmpfsBlocks<N>, length: usize,
        pinned: impl Fn(usize) -> bool) -> Result<(), i64> {
        if length > i64::MAX as usize { return Err(-27); }
        self.prepare_resize(pool, length, 0, pinned)?;
        if length < self.length {
            self.release_from(pool, length.div_ceil(BLOCK));
            let tail = length % BLOCK;
            if tail != 0 {
                let mut index = self.head;
                while index != NONE {
                    if pool.data.links[index].logical.load(Relaxed) == length / BLOCK {
                        for byte in &pool.data.bytes[index][tail..] { byte.store(0, Relaxed); }
                        break;
                    }
                    index = pool.data.links[index].next.load(Relaxed);
                }
            }
        }
        if self.length != length { self.touch(pool); }
        self.length = length;
        Ok(())
    }
    pub(crate) fn len(&self) -> usize { self.length }
    // Return the first block at or after target, and its predecessor
    // when insertion is needed. Truncation and remapping clear the cursor.
    fn seek<const N: usize>(&self, pool: &TmpfsBlocks<N>, target: usize) -> (usize, usize) {
        let mut previous = NONE;
        let mut current = if self.cursor != NONE && pool.data.links[self.cursor].logical.load(Relaxed) <= target {
            self.cursor
        } else {
            self.head
        };
        while current != NONE && pool.data.links[current].logical.load(Relaxed) < target {
            previous = current;
            current = pool.data.links[current].next.load(Relaxed);
        }
        (previous, current)
    }
    pub(crate) fn read<const N: usize>(&mut self, pool: &TmpfsBlocks<N>, offset: usize, out: &mut [u8]) -> usize {
        let count = self.length.saturating_sub(offset).min(out.len());
        if count == 0 { return 0; }
        let (_, mut index) = self.seek(pool, offset / BLOCK);
        let mut copied = 0;
        while copied < count {
            let pos = offset + copied;
            let logical = pos / BLOCK;
            while index != NONE && pool.data.links[index].logical.load(Relaxed) < logical { index = pool.data.links[index].next.load(Relaxed); }
            let within = pos % BLOCK;
            let n = (BLOCK - within).min(count - copied);
            let dest = &mut out[copied..copied+n];
            if index != NONE && pool.data.links[index].logical.load(Relaxed) == logical {
                self.cursor = index;
                for (dst, src) in dest.iter_mut().zip(&pool.data.bytes[index][within..]) { *dst = src.load(Relaxed); }
            } else { dest.fill(0); }
            copied += n;
        }
        count
    }
    pub(crate) fn write<const N: usize>(&mut self, pool: &mut TmpfsBlocks<N>, start: usize, data: &[u8]) -> Result<(), i64> {
        if data.is_empty() { return Ok(()); }
        let end = start.checked_add(data.len()).filter(|&n| n <= i64::MAX as usize).ok_or(-27)?;
        self.reserve(pool, start, end, |logical, block| {
            let base = logical * BLOCK;
            let begin = start.max(base);
            let limit = end.min(base + BLOCK);
            for (dst, src) in block[begin-base..limit-base].iter().zip(&data[begin-start..limit-start]) {
                dst.store(*src, Relaxed);
            }
        })?;
        self.touch(pool);
        Ok(())
    }

    pub(crate) fn allocate<const N: usize>(&mut self, pool: &mut TmpfsBlocks<N>, start: usize,
        length: usize, mode: AllocationMode) -> Result<(), i64> {
        if length == 0 { return Err(-22); }
        let end = start.checked_add(length).filter(|&n| n <= i64::MAX as usize).ok_or(-27)?;
        match mode {
            AllocationMode::Reserve => return self.reserve(pool, start, end, |_, _| {}),
            AllocationMode::ZeroRange => self.reserve(pool, start, end, |logical, block| {
                Self::zero_part(block, logical, start, end);
            })?,
            AllocationMode::PunchHoleKeepSize => {
                if start >= self.length { return Ok(()); }
                self.punch_hole(pool, start, end);
            }
        }
        self.touch(pool);
        Ok(())
    }

    fn zero_part(block: &[AtomicU8; BLOCK], logical: usize, start: usize, end: usize) {
        let base = logical.saturating_mul(BLOCK);
        for byte in block.iter().take(end.saturating_sub(base)).skip(start.saturating_sub(base)) {
            byte.store(0, Relaxed);
        }
    }

    fn punch_hole<const N: usize>(&mut self, pool: &mut TmpfsBlocks<N>, start: usize, end: usize) {
        // Sparse blocks can be returned immediately. A shared mapping needs
        // the same contiguous frames until unmap, so zero them in place.
        let mapped = self.head < TmpfsBlocks::<N>::RESERVED;
        self.cursor = NONE;
        let mut previous = NONE;
        let mut current = self.head;
        while let Some(link) = pool.data.links.get(current) {
            let logical = link.logical.load(Relaxed);
            if logical >= end.div_ceil(BLOCK) { break; }
            if !mapped && (start.div_ceil(BLOCK)..end / BLOCK).contains(&logical) {
                current = pool.release(current);
                if let Some(prev) = pool.data.links.get(previous) {
                    prev.next.store(current, Relaxed);
                } else {
                    self.head = current;
                }
            } else {
                if logical >= start / BLOCK {
                    if let Some(block) = pool.data.bytes.get(current) {
                        Self::zero_part(block, logical, start, end);
                    }
                }
                previous = current;
                current = link.next.load(Relaxed);
            }
        }
    }

    fn reserve<const N: usize>(&mut self, pool: &mut TmpfsBlocks<N>, start: usize, end: usize,
        mut visit: impl FnMut(usize, &[AtomicU8; BLOCK])) -> Result<(), i64> {
        let range = start / BLOCK..end.div_ceil(BLOCK);
        if end > self.length && self.head < TmpfsBlocks::<N>::RESERVED {
            // Charge the promoted prefix and only the new blocks touched by
            // this write. A sparse seek past EOF leaves the gap unallocated.
            let first = range.start.max(self.length.div_ceil(BLOCK));
            let additional = range.end.saturating_sub(first);
            self.prepare_resize(pool, end, additional, super::is_file_page_mapped)?;
        }
        let (mut previous, mut current) = self.seek(pool, range.start);
        let mut needed = range.len();
        let mut index = current;
        while index != NONE && pool.data.links[index].logical.load(Relaxed) < range.end {
            needed -= 1;
            index = pool.data.links[index].next.load(Relaxed);
        }
        if needed > pool.available { return Err(-28); }

        for logical in range {
            if current == NONE || pool.data.links[current].logical.load(Relaxed) != logical {
                let free = pool.take(logical, current);
                if previous == NONE { self.head = free; } else { pool.data.links[previous].next.store(free, Relaxed); }
                current = free;
            }
            visit(logical, &pool.data.bytes[current]);
            previous = current;
            current = pool.data.links[current].next.load(Relaxed);
        }
        self.cursor = previous;
        self.length = self.length.max(end);
        Ok(())
    }
}

// Keep sparse-file fixtures independent of small mapping windows. When
// the shared prefix fits, provide its storage in addition to the test quota.
#[cfg(test)]
const fn fixture_blocks(sparse: usize) -> usize {
    if BLOCK == 4096 && FILE_PAGES < sparse { FILE_PAGES + sparse } else { sparse }
}

#[test]
fn pool_exhaustion_is_atomic_and_reused_blocks_hide_old_contents() {
    let mut blocks = TmpfsBlocks::<{ fixture_blocks(2) }>::new(Box::new(TmpfsStorage::empty()));
    let mut first = TemporaryFile::empty();
    let mut second = TemporaryFile::empty();
    first.write(&mut blocks, 0, &[0xa5; BLOCK]).unwrap();
    assert_eq!(second.write(&mut blocks, 0, &[3; BLOCK+1]), Err(-28));
    assert_eq!(second.len(), 0);
    second.write(&mut blocks, BLOCK, &[1]).unwrap();
    first.clear_contents(&mut blocks);
    second.write(&mut blocks, 5, &[4]).unwrap();
    let mut result = [0xff; BLOCK+1];
    assert_eq!(second.read(&blocks, 0, &mut result), result.len());
    assert_eq!(&result[..5], &[0; 5]);
    assert_eq!(result[5], 4);
    assert!(result[6..BLOCK].iter().all(|&n| n == 0));
    assert_eq!(result[BLOCK], 1);
}

#[test]
fn truncate_releases_blocks_and_regrowth_reads_zeroes() {
    let mut pool = TmpfsBlocks::<{ fixture_blocks(2) }>::new(Box::new(TmpfsStorage::empty()));
    let mut file = TemporaryFile::empty();
    file.write(&mut pool, 0, &[7; BLOCK * 2]).unwrap();
    file.resize(&mut pool, 1).unwrap();
    let mut other = TemporaryFile::empty();
    other.write(&mut pool, 0, &[9; BLOCK]).unwrap();
    file.resize(&mut pool, BLOCK * 2).unwrap();
    let mut bytes = [1; BLOCK * 2];
    assert_eq!(file.read(&pool, 0, &mut bytes), bytes.len());
    assert_eq!(bytes[0], 7);
    assert!(bytes[1..].iter().all(|&b| b == 0));
    // The old last block now belongs to the other file. A write to the
    // original logical offset must allocate again, even after sparse regrowth.
    assert_eq!(file.write(&mut pool, BLOCK, &[3]), Err(-28));
    let mut preserved = [0];
    assert_eq!(other.read(&pool, 0, &mut preserved), 1);
    assert_eq!(preserved, [9]);
    assert_eq!(file.resize(&mut pool, usize::MAX), Err(-27));
    assert_eq!(file.len(), bytes.len());
}

#[test]
fn sparse_writes_in_reverse_order_preserve_holes() {
    let mut pool = TmpfsBlocks::<{ fixture_blocks(2) }>::new(Box::new(TmpfsStorage::empty()));
    let mut file = TemporaryFile::empty();
    let offset = 1500 * 1024 * 1024 - 1;
    file.write(&mut pool, offset, &[9]).unwrap();
    file.write(&mut pool, 0, &[7]).unwrap();
    let mut bytes = [1; 2];
    assert_eq!(file.read(&pool, offset - 1, &mut bytes), 2);
    assert_eq!(bytes, [0, 9]);
    assert_eq!(file.write(&mut pool, BLOCK, &[3]), Err(-28));
    assert_eq!(file.read(&pool, 0, &mut bytes), 2);
    assert_eq!(bytes, [7, 0]);
}

#[test]
fn reservations_charge_only_holes_and_fail_atomically() {
    let mut pool = TmpfsBlocks::<{ fixture_blocks(3) }>::new(Box::new(TmpfsStorage::empty()));
    let mut file = TemporaryFile::empty();
    file.write(&mut pool, BLOCK, &[42]).unwrap();
    assert_eq!(file.allocate(&mut pool, 0, 4 * BLOCK, AllocationMode::Reserve), Err(-28));
    assert_eq!(file.len(), BLOCK + 1);
    file.allocate(&mut pool, 0, 3 * BLOCK, AllocationMode::Reserve).unwrap();
    file.allocate(&mut pool, 1, 2 * BLOCK, AllocationMode::Reserve).unwrap();
    let mut other = TemporaryFile::empty();
    assert_eq!(other.allocate(&mut pool, 0, 1, AllocationMode::Reserve), Err(-28));
    let mut bytes = [1; 3];
    assert_eq!(file.read(&pool, BLOCK - 1, &mut bytes), 3);
    assert_eq!(bytes, [0, 42, 0]);
    file.resize(&mut pool, BLOCK).unwrap();
    other.allocate(&mut pool, 0, 2 * BLOCK, AllocationMode::Reserve).unwrap();
}

#[test]
#[cfg(large_tmpfs)]
fn mapped_file_bytes_are_separate_from_links_and_stay_pinned_after_close() {
    if FILE_PAGES == 0 { return; }
    const COUNT: usize = FILE_PAGES + 1;
    let mut pool = TmpfsBlocks::<COUNT>::new(Box::new(TmpfsStorage::empty()));
    assert_eq!(core::mem::offset_of!(TmpfsStorage<COUNT>, links), COUNT * BLOCK);
    let mut file = TemporaryFile::empty();
    let len = BLOCK * FILE_PAGES;
    file.create(&mut pool, b"/tmp/shared", 0o600).unwrap();
    file.resize(&mut pool, len).unwrap();
    assert_eq!(file.map(&mut pool, 0, len - 1, |_| false), Err(-22));
    file.write(&mut pool, len - 1, b"z").unwrap();
    assert_eq!(file.snapshot(&mut pool, 0, len, |_| false), Ok(0));
    assert_eq!(file.snapshot(&mut pool, 1, len, |_| false), Err(-12));
    file.write(&mut pool, len - 1, b"x").unwrap();
    assert_eq!(pool.data.bytes[FILE_PAGES - 1][BLOCK - 1].load(Relaxed), b'z');
    pool.release_replies(|i| i == 0);
    assert_eq!(file.snapshot(&mut pool, 1, len, |i| i == 0), Err(-12));
    assert_eq!(file.snapshot(&mut pool, 0, len - 1, |_| false), Ok(0));
    assert_eq!(pool.data.bytes[FILE_PAGES - 1][BLOCK - 1].load(Relaxed), 0);
    pool.release_replies(|i| i == 0);
    file.write(&mut pool, len - 1, b"z").unwrap();
    file.unlink();
    assert_eq!(file.map(&mut pool, 0, len, |_| false), Ok(0));
    assert_eq!(pool.data.bytes[FILE_PAGES - 1][BLOCK - 1].load(Relaxed), b'z');
    pool.data.bytes[0][0].store(42, Relaxed);
    let mut byte = [0];
    assert_eq!(file.read(&pool, 0, &mut byte), 1);
    assert_eq!(byte, [42]);
    file.write(&mut pool, len - 1, b"a").unwrap();
    assert_eq!(pool.data.bytes[FILE_PAGES - 1][BLOCK - 1].load(Relaxed), b'a');
    assert_eq!(file.resize(&mut pool, 0), Err(-16));
    file.clear_contents(&mut pool);
    file.resize(&mut pool, len).unwrap();
    assert_eq!(file.map(&mut pool, 1, len, |_| false), Err(-12));
    pool.release_replies(|i| i == 0);
    assert_eq!(file.map(&mut pool, 1, len, |i| i == 0), Err(-12));
    assert_eq!(file.map(&mut pool, 1, len, |_| false), Ok(0));
    assert_eq!(pool.data.bytes[0][0].load(Relaxed), 0);
}

#[test]
fn read_cursor_handles_backward_seeks_and_sparse_insertion() {
    let mut pool = TmpfsBlocks::<{ fixture_blocks(4) }>::new(Box::new(TmpfsStorage::empty()));
    let mut file = TemporaryFile::empty();
    for i in [0, 2, 3] {
        file.write(&mut pool, i * BLOCK, &[i as u8 + 1]).unwrap();
    }
    let mut byte = [0];
    for i in [0, 2, 3, 1, 0] {
        assert_eq!(file.read(&pool, i * BLOCK, &mut byte), 1);
        assert_eq!(byte, [if i == 1 { 0 } else { i as u8 + 1 }]);
    }
    file.write(&mut pool, BLOCK, &[2]).unwrap();
    for i in 0..4 {
        assert_eq!(file.read(&pool, i * BLOCK, &mut byte), 1);
        assert_eq!(byte, [i as u8 + 1]);
        assert_eq!(pool.data.links[file.cursor].logical.load(Relaxed), i);
    }
}

#[test]
fn mtime_tracks_wall_clock_without_losing_same_tick_edits() {
    let mut blocks = TmpfsBlocks::<1>::new(Box::new(TmpfsStorage::empty()));
    let mut file = TemporaryFile::empty();
    blocks.sample_clock(1_800_000_000_123);
    file.write(&mut blocks, 0, b"a").unwrap();
    assert_eq!(file.modified, [1_800_000_000, 123_000_000]);
    blocks.sample_clock(1_800_000_000_123);
    file.write(&mut blocks, 0, b"b").unwrap();
    assert_eq!(file.modified, [1_800_000_000, 123_000_001]);
    blocks.sample_clock(u64::MAX);
    blocks.sample_clock(1_800_000_001_000);
    file.write(&mut blocks, 0, b"c").unwrap();
    assert_eq!(file.modified, [1_800_000_001, 0]);
}

#[test]
fn same_size_writes_change_mtime_but_failed_and_empty_writes_preserve_it() {
    let mut blocks = TmpfsBlocks::<1>::new(Box::new(TmpfsStorage::empty()));
    let mut file = TemporaryFile::empty();
    file.write(&mut blocks, 0, b"one").unwrap();
    let first = file.modified;
    file.write(&mut blocks, 0, b"two").unwrap();
    assert_ne!(file.modified, first);
    file.modified = [42, 123];
    file.write(&mut blocks, 0, b"").unwrap();
    assert_eq!(file.write(&mut blocks, BLOCK, b"x"), Err(-28));
    assert_eq!(file.modified, [42, 123]);
    file.resize(&mut blocks, 2).unwrap();
    assert_ne!(file.modified, [42, 123]);
    let resized = file.modified;
    file.clear_contents(&mut blocks);
    assert_ne!(file.modified, resized);
}

#[test]
#[cfg(large_tmpfs)]
fn named_file_maps_share_bytes_across_open_and_unlink() {
    if FILE_PAGES == 0 { return; }
    let mut pool = TmpfsBlocks::<{ FILE_PAGES + 1 }>::new(Box::new(TmpfsStorage::empty()));
    let mut file = TemporaryFile::empty();
    file.create(&mut pool, b"/tmp/index", 0o600).unwrap();
    file.write(&mut pool, BLOCK - 1, b"x").unwrap();
    assert_eq!(file.map(&mut pool, 0, BLOCK, |_| false), Ok(0));
    pool.release_replies(|i| i == 0);
    assert_eq!(file.name(), b"/tmp/index");
    assert_eq!(pool.data.bytes[0][BLOCK - 1].load(Relaxed), b'x');
    pool.data.bytes[0][0].store(7, Relaxed);
    // Another descriptor gets the live frames even when already pinned.
    assert_eq!(file.map(&mut pool, 1, BLOCK, |_| true), Ok(0));
    assert_eq!(pool.data.bytes[0][0].load(Relaxed), 7);
    assert_eq!(file.resize(&mut pool, 2 * BLOCK), Err(-16));
    file.unlink();
    assert_eq!(file.map(&mut pool, 0, BLOCK, |_| true), Ok(0));
}

#[test]
fn empty_file_creation_and_reuse_start_with_current_mtime() {
    let mut blocks = TmpfsBlocks::<1>::new(Box::new(TmpfsStorage::empty()));
    let mut file = TemporaryFile::empty();
    for second in [1_800_000_000i64, 1_800_000_005] {
        blocks.sample_clock(second as u64 * 1000);
        file.create(&mut blocks, b"/tmp/empty", 0o600).unwrap();
        assert_eq!(file.modified, [second, 0]);
        assert_eq!(file.length, 0);
        file.unlink();
    }
}

#[test]
fn pending_replies_preserve_first_fit_across_fragmented_mappings() {
    const PAGES: usize = 6;
    let ranges = || (0..=PAGES).flat_map(|start| (start..=PAGES).map(move |end| start..end));
    for a in ranges() {
        for b in ranges() {
            let pending = [a.clone(), b];
            for mask in 0..1u32 << PAGES {
                let busy = |page: usize| mask & (1 << page) != 0;
                for pages in 1..=PAGES + 1 {
                    let expected = (0..PAGES).find(|&start| {
                        start + pages <= PAGES && (start..start + pages).all(|i| {
                            !busy(i) && !pending.iter().any(|r| r.contains(&i))
                        })
                    });
                    assert_eq!(first_free_run(PAGES, pages, &pending, busy), expected,
                        "pending={pending:?} mask={mask:b} pages={pages}");
                }
            }
        }
    }
}

#[cfg(test)]
#[test]
fn runtime_budget_is_shared_by_files_and_recovered_on_truncate() {
    const PER_PAGE: usize = 4096 / BLOCK;
    let mut pool = TmpfsBlocks::<{ 2 * PER_PAGE }>::new(Box::new(TmpfsStorage::empty()));
    assert!(pool.limit_pages(u64::MAX).is_none());
    assert!(pool.limit_pages(3).is_none());
    pool.limit_pages(1).unwrap();
    assert_eq!(pool.space(), (PER_PAGE, PER_PAGE));
    let mut a = TemporaryFile::empty();
    let mut b = TemporaryFile::empty();
    a.write(&mut pool, 0, &[1; 4096]).unwrap();
    assert_eq!(b.write(&mut pool, 0, &[2]), Err(-28));
    assert_eq!(pool.space(), (PER_PAGE, 0));
    a.resize(&mut pool, 0).unwrap();
    assert_eq!(pool.space(), (PER_PAGE, PER_PAGE));
    b.write(&mut pool, 0, &[2; 4096]).unwrap();
    assert_eq!(a.write(&mut pool, 0, &[3]), Err(-28));
    let mut empty = TmpfsBlocks::<1>::new(Box::new(TmpfsStorage::empty()));
    empty.limit_pages(0).unwrap();
    assert_eq!(empty.space(), (0, 0));
    assert_eq!(a.write(&mut empty, 0, &[4]), Err(-28));
}

#[test]
#[cfg(large_tmpfs)]
fn unmapped_file_can_grow_and_return_to_sparse_storage() {
    if FILE_PAGES == 0 { return; }
    let mut pool = TmpfsBlocks::<{ FILE_PAGES + 1 }>::new(Box::new(TmpfsStorage::empty()));
    let mut file = TemporaryFile::empty();
    file.write(&mut pool, BLOCK - 2, b"x").unwrap();
    assert_eq!(file.map(&mut pool, 0, BLOCK - 1, |_| false), Ok(0));
    assert_eq!(file.resize(&mut pool, BLOCK * 2), Err(-16));
    pool.release_replies(|i| i == 0);
    assert_eq!(file.prepare_resize(&mut pool, BLOCK * 2, 0, |_| true), Err(-16));
    pool.data.bytes[0][BLOCK - 2].store(7, Relaxed);
    pool.data.bytes[0][BLOCK - 1].store(99, Relaxed);
    file.resize(&mut pool, BLOCK * 2).unwrap();
    let mut pair = [1; 2];
    assert_eq!(file.read(&pool, BLOCK - 2, &mut pair), 2);
    assert_eq!(pair, [7, 0]);
    assert_eq!(pool.free_run(FILE_PAGES, |_| false), Some(0));
    file.resize(&mut pool, 0).unwrap();
    assert_eq!(pool.available, 1);
}

#[test]
#[cfg(large_tmpfs)]
fn extending_a_former_mapping_reserves_the_entire_write_before_copying() {
    if FILE_PAGES == 0 { return; }
    let mut pool = TmpfsBlocks::<{ FILE_PAGES + 2 }>::new(Box::new(TmpfsStorage::empty()));
    let mut file = TemporaryFile::empty();
    file.write(&mut pool, 0, b"x").unwrap();
    file.map(&mut pool, 0, 1, |_| false).unwrap();
    assert_eq!(file.write(&mut pool, BLOCK, b"y"), Err(-16));
    pool.release_replies(|i| i == 0);
    assert_eq!(file.allocate(&mut pool, BLOCK, BLOCK * 2, AllocationMode::Reserve), Err(-28));
    assert_eq!(file.len(), 1);
    assert_eq!(pool.available, 2);
    file.write(&mut pool, 4 * BLOCK, b"z").unwrap();
    assert_eq!(pool.available, 0);
    let mut byte = [0];
    for (offset, expected) in [(0, b'x'), (BLOCK, 0), (4 * BLOCK, b'z')] {
        assert_eq!(file.read(&pool, offset, &mut byte), 1);
        assert_eq!(byte, [expected]);
    }
}

#[test]
#[cfg(large_tmpfs)]
fn mapped_growth_within_the_last_page_preserves_aliases_and_zeroes_gaps() {
    if FILE_PAGES == 0 { return; }
    let mut pool = TmpfsBlocks::<{ FILE_PAGES + 1 }>::new(Box::new(TmpfsStorage::empty()));
    let mut file = TemporaryFile::empty();
    file.write(&mut pool, 0, b"x").unwrap();
    let page = file.map(&mut pool, 0, 1, |_| false).unwrap();
    pool.data.bytes[page][1].store(99, Relaxed);
    file.resize(&mut pool, 2).unwrap();
    assert_eq!(pool.data.bytes[page][1].load(Relaxed), 0);
    pool.data.bytes[page][2].store(99, Relaxed);
    file.write(&mut pool, BLOCK - 1, b"z").unwrap();
    assert_eq!(pool.data.bytes[page][2].load(Relaxed), 0);
    assert_eq!(pool.data.bytes[page][BLOCK - 1].load(Relaxed), b'z');
    assert_eq!(file.map(&mut pool, 1, BLOCK, |_| true), Ok(page));
    assert_eq!(file.resize(&mut pool, BLOCK + 1), Err(-16));
}

#[test]
#[cfg(large_tmpfs)]
fn shrinking_inside_a_mapped_page_keeps_aliases_and_discards_the_tail() {
    if FILE_PAGES == 0 { return; }
    let mut pool = TmpfsBlocks::<{ FILE_PAGES + 1 }>::new(Box::new(TmpfsStorage::empty()));
    let mut file = TemporaryFile::empty();
    file.write(&mut pool, BLOCK - 2, b"ab").unwrap();
    let page = file.map(&mut pool, 0, BLOCK, |_| false).unwrap();
    assert_eq!(file.resize(&mut pool, BLOCK - 1), Ok(()));
    assert_eq!(pool.data.bytes[page][BLOCK - 2].load(Relaxed), b'a');
    assert_eq!(pool.data.bytes[page][BLOCK - 1].load(Relaxed), 0);
    assert_eq!(file.map(&mut pool, 1, BLOCK - 1, |_| true), Ok(page));
    assert_eq!(file.resize(&mut pool, 0), Err(-16));
    pool.data.bytes[page][BLOCK - 1].store(99, Relaxed);
    file.resize(&mut pool, BLOCK).unwrap();
    let mut tail = [0; 2];
    assert_eq!(file.read(&pool, BLOCK - 2, &mut tail), 2);
    assert_eq!(tail, [b'a', 0]);
}

#[test]
#[cfg(large_tmpfs)]
fn live_mapping_can_extend_into_free_frames_without_moving_the_prefix() {
    if FILE_PAGES < 2 { return; }
    let mut pool = TmpfsBlocks::<{ FILE_PAGES + 1 }>::new(Box::new(TmpfsStorage::empty()));
    let mut file = TemporaryFile::empty();
    file.write(&mut pool, 0, b"x").unwrap();
    assert_eq!(file.map(&mut pool, 0, 1, |_| false), Ok(0));
    pool.release_replies(|_| true);
    pool.data.bytes[0][1].store(99, Relaxed);
    pool.data.bytes[1][0].store(98, Relaxed);
    pool.pending[1] = 1..2;
    let pinned = |i| i == 0;
    let length = BLOCK + 1;
    assert_eq!(file.resize_with_pins(&mut pool, length, pinned), Err(-16));
    assert_eq!(pool.data.bytes[0][1].load(Relaxed), 99);
    assert_eq!(pool.data.bytes[1][0].load(Relaxed), 98);
    pool.release_replies(|_| true);
    assert_eq!(file.resize_with_pins(&mut pool, length, |_| true), Err(-16));
    let mut neighbor = TemporaryFile::empty();
    neighbor.resize(&mut pool, BLOCK).unwrap();
    assert_eq!(neighbor.map(&mut pool, 1, BLOCK, pinned), Ok(1));
    pool.release_replies(|_| true);
    neighbor.write(&mut pool, 0, b"z").unwrap();
    assert_eq!(file.resize_with_pins(&mut pool, length, pinned), Err(-16));
    assert_eq!(pool.data.bytes[1][0].load(Relaxed), b'z');
    assert_eq!(file.len(), 1);
    neighbor.resize(&mut pool, 0).unwrap();
    assert_eq!(file.resize_with_pins(&mut pool, length, pinned), Ok(()));
    assert_eq!(file.map(&mut pool, 0, length, pinned), Ok(0));
    assert_eq!(pool.available, 1);
    assert_eq!(pool.data.bytes[0][0].load(Relaxed), b'x');
    assert_eq!(pool.data.bytes[0][1].load(Relaxed), 0);
    assert_eq!(pool.data.bytes[1][0].load(Relaxed), 0);
    file.write(&mut pool, BLOCK, b"y").unwrap();
    assert_eq!(pool.data.bytes[1][0].load(Relaxed), b'y');
    pool.release_replies(|_| true);
    assert_eq!(file.resize_with_pins(&mut pool, BLOCK, |_| true), Err(-16));
    assert_eq!(file.resize_with_pins(&mut pool, BLOCK, pinned), Ok(()));
    assert_eq!(pool.free_run(1, pinned), Some(1));
}

#[test]
fn punching_a_hole_releases_only_whole_blocks_and_preserves_eof() {
    use AllocationMode::{PunchHoleKeepSize, ZeroRange};
    let mut pool = TmpfsBlocks::<{ fixture_blocks(4) }>::new(Box::new(TmpfsStorage::empty()));
    let mut file = TemporaryFile::empty();
    file.write(&mut pool, 0, &[7; BLOCK * 4]).unwrap();
    assert_eq!(pool.available, 0);
    file.allocate(&mut pool, BLOCK - 1, BLOCK * 2 + 2, PunchHoleKeepSize).unwrap();
    assert_eq!(pool.available, 2);
    assert_eq!(file.len(), BLOCK * 4);
    let mut pair = [9; 2];
    for (offset, expected) in [(BLOCK - 2, [7, 0]), (BLOCK, [0, 0]), (BLOCK * 3, [0, 7])] {
        assert_eq!(file.read(&pool, offset, &mut pair), 2);
        assert_eq!(pair, expected);
    }
    assert_eq!(file.allocate(&mut pool, 0, BLOCK * 5, ZeroRange), Err(-28));
    assert_eq!(file.len(), BLOCK * 4);
    assert_eq!(file.read(&pool, 0, &mut pair), 2);
    assert_eq!(pair, [7; 2]);
    file.allocate(&mut pool, 0, BLOCK * 5, PunchHoleKeepSize).unwrap();
    assert_eq!(pool.available, 4);
    file.allocate(&mut pool, BLOCK * 5, 1, ZeroRange).unwrap();
    assert_eq!(pool.available, 3);
    assert_eq!(file.len(), BLOCK * 5 + 1);
    assert_eq!(file.read(&pool, BLOCK * 5 - 1, &mut pair), 2);
    assert_eq!(pair, [0; 2]);
}

#[test]
#[cfg(large_tmpfs)]
fn hole_punch_keeps_shared_aliases_coherent() {
    if FILE_PAGES == 0 { return; }
    let mut pool = TmpfsBlocks::<{ FILE_PAGES + 1 }>::new(Box::new(TmpfsStorage::empty()));
    let mut file = TemporaryFile::empty();
    file.write(&mut pool, 0, &[1; BLOCK]).unwrap();
    let page = file.map(&mut pool, 0, BLOCK, |_| false).unwrap();
    file.allocate(&mut pool, 0, BLOCK, AllocationMode::PunchHoleKeepSize).unwrap();
    assert!(pool.data.bytes[page].iter().all(|byte| byte.load(Relaxed) == 0));
    assert_eq!(file.map(&mut pool, 1, BLOCK, |_| true), Ok(page));
    pool.data.bytes[page][0].store(5, Relaxed);
    let mut data = [0];
    assert_eq!(file.read(&pool, 0, &mut data), 1);
    assert_eq!(data, [5]);
}
