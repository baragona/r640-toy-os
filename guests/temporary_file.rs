// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

// Each allocated block belongs to one inode. Holes consume no blocks.
pub(crate) const BLOCK: usize = if cfg!(large_tmpfs) { 4096 } else { 512 };
#[cfg(large_tmpfs)]
const _: () = assert!(core::mem::size_of::<Storage<1>>() == 4112);
const NONE: usize = usize::MAX;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering::Relaxed};
#[repr(C)]
struct Link {
    logical: AtomicUsize,
    next: AtomicUsize,
}
// Keep every link out of the page-aligned payload region. The monitor
// may grant a client access to payload pages, never the allocator links.
#[repr(C)]
pub(crate) struct Storage<const N: usize> {
    bytes: [[AtomicU8; BLOCK]; N],
    links: [Link; N],
}
impl<const N: usize> Storage<N> {
    pub(crate) const fn empty() -> Self {
        Self {
            bytes: [const { [const { AtomicU8::new(0) }; BLOCK] }; N],
            links: [const { Link { logical: AtomicUsize::new(0), next: AtomicUsize::new(0) } }; N],
        }
    }
}

// The kernel guest is single-threaded. Its fixed block pool lives in private
// zero-filled RAM, so building the socket service never copies it on the stack.
pub struct Blocks<const N: usize> {
    data: super::FileBacking<Storage<N>>,
    // Released blocks reuse their inode link until the next allocation.
    released: usize,
    unused: usize,
    available: usize,
}
impl<const N: usize> Blocks<N> {
    pub fn new(data: super::FileBacking<Storage<N>>) -> Self {
        Self { data, released: NONE, unused: 0, available: N }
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
    fn release(&mut self, index: usize) -> usize {
        self.available += 1;
        let next = self.data.links[index].next.swap(self.released, Relaxed);
        self.released = index;
        next
    }
}
pub struct TemporaryFile {
    name: [u8; 192],
    name_len: usize,
    pub mode: u32,
    pub fifo: Option<usize>,
    pub write_lock_owner: Option<u8>,
    head: usize,
    last_written: usize,
    length: usize,
    pub modified: [i64; 2],
}
impl TemporaryFile {
    pub const fn empty() -> Self {
        Self { name: [0; 192], name_len: 0, mode: 0, fifo: None, write_lock_owner: None, head: NONE, last_written: NONE, length: 0, modified: [0; 2] }
    }
    pub fn create<const N: usize>(&mut self, pool: &mut Blocks<N>, name: &[u8], mode: u32) -> Result<(), i64> {
        if name.is_empty() || name.len() > self.name.len() { return Err(-36); }
        self.clear_contents(pool);
        *self = Self::empty();
        self.name[..name.len()].copy_from_slice(name);
        self.name_len = name.len();
        self.mode = mode;
        Ok(())
    }
    pub fn name(&self) -> &[u8] { &self.name[..self.name_len] }
    pub fn rename(&mut self, name: &[u8]) -> Result<(), i64> {
        let dest = self.name.get_mut(..name.len()).ok_or(-36)?;
        dest.copy_from_slice(name);
        self.name_len = name.len();
        Ok(())
    }
    pub fn unlink(&mut self) { self.name_len = 0; }
    pub fn clear_contents<const N: usize>(&mut self, pool: &mut Blocks<N>) {
        self.release_from(pool, 0);
        self.length = 0;
    }
    // Links are ordered by logical block number, so truncation drops a suffix.
    fn release_from<const N: usize>(&mut self, pool: &mut Blocks<N>, first: usize) {
        self.last_written = NONE;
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
    pub fn resize<const N: usize>(&mut self, pool: &mut Blocks<N>, length: usize) -> Result<(), i64> {
        if length > i64::MAX as usize { return Err(-27); }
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
        self.length = length;
        Ok(())
    }
    pub fn len(&self) -> usize { self.length }
    pub fn read<const N: usize>(&self, pool: &Blocks<N>, offset: usize, out: &mut [u8]) -> usize {
        let count = self.length.saturating_sub(offset).min(out.len());
        let mut index = self.head;
        let mut copied = 0;
        while copied < count {
            let pos = offset + copied;
            let logical = pos / BLOCK;
            while index != NONE && pool.data.links[index].logical.load(Relaxed) < logical { index = pool.data.links[index].next.load(Relaxed); }
            let within = pos % BLOCK;
            let n = (BLOCK - within).min(count - copied);
            let dest = &mut out[copied..copied+n];
            if index != NONE && pool.data.links[index].logical.load(Relaxed) == logical {
                for (dst, src) in dest.iter_mut().zip(&pool.data.bytes[index][within..]) { *dst = src.load(Relaxed); }
            } else { dest.fill(0); }
            copied += n;
        }
        count
    }
    pub fn write<const N: usize>(&mut self, pool: &mut Blocks<N>, start: usize, data: &[u8]) -> Result<(), i64> {
        if data.is_empty() { return Ok(()); }
        let end = start.checked_add(data.len()).filter(|&n| n <= i64::MAX as usize).ok_or(-27)?;
        self.reserve(pool, start, end, |logical, block| {
            let base = logical * BLOCK;
            let begin = start.max(base);
            let limit = end.min(base + BLOCK);
            for (dst, src) in block[begin-base..limit-base].iter().zip(&data[begin-start..limit-start]) {
                dst.store(*src, Relaxed);
            }
        })
    }

    pub fn allocate<const N: usize>(&mut self, pool: &mut Blocks<N>, start: usize, length: usize) -> Result<(), i64> {
        if length == 0 { return Err(-22); }
        let end = start.checked_add(length).filter(|&n| n <= i64::MAX as usize).ok_or(-27)?;
        self.reserve(pool, start, end, |_, _| {})
    }

    fn reserve<const N: usize>(&mut self, pool: &mut Blocks<N>, start: usize, end: usize,
        mut visit: impl FnMut(usize, &[AtomicU8; BLOCK])) -> Result<(), i64> {
        let range = start / BLOCK..end.div_ceil(BLOCK);
        // Consecutive small writes often revisit the same block. Only skip
        // a cached block when it strictly precedes the first requested one.
        let mut previous = NONE;
        let mut current = self.head;
        if self.last_written != NONE {
            let cached = &pool.data.links[self.last_written];
            let logical = cached.logical.load(Relaxed);
            if logical < range.start {
                previous = self.last_written;
                current = cached.next.load(Relaxed);
            } else if logical == range.start {
                // The first iteration reuses this block, so needs no predecessor.
                current = self.last_written;
            }
        }
        while current != NONE && pool.data.links[current].logical.load(Relaxed) < range.start {
            previous = current;
            current = pool.data.links[current].next.load(Relaxed);
        }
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
        self.last_written = previous;
        self.length = self.length.max(end);
        Ok(())
    }
}

#[test]
fn pool_exhaustion_is_atomic_and_reused_blocks_hide_old_contents() {
    let mut blocks = Blocks::<2>::new(Box::new(Storage::empty()));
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
    let mut pool = Blocks::<2>::new(Box::new(Storage::empty()));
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
    let mut pool = Blocks::<2>::new(Box::new(Storage::empty()));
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
    let mut pool = Blocks::<3>::new(Box::new(Storage::empty()));
    let mut file = TemporaryFile::empty();
    file.write(&mut pool, BLOCK, &[42]).unwrap();
    assert_eq!(file.allocate(&mut pool, 0, 4 * BLOCK), Err(-28));
    assert_eq!(file.len(), BLOCK + 1);
    file.allocate(&mut pool, 0, 3 * BLOCK).unwrap();
    file.allocate(&mut pool, 1, 2 * BLOCK).unwrap();
    let mut other = TemporaryFile::empty();
    assert_eq!(other.allocate(&mut pool, 0, 1), Err(-28));
    let mut bytes = [1; 3];
    assert_eq!(file.read(&pool, BLOCK - 1, &mut bytes), 3);
    assert_eq!(bytes, [0, 42, 0]);
    file.resize(&mut pool, BLOCK).unwrap();
    other.allocate(&mut pool, 0, 2 * BLOCK).unwrap();
}
