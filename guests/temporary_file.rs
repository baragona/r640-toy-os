// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

// Each allocated block belongs to one inode. Holes consume no blocks.
pub(crate) const BLOCK: usize = 512;
const NONE: usize = usize::MAX;
use core::sync::atomic::{AtomicU8, Ordering::Relaxed};
pub(crate) type Block = [AtomicU8; BLOCK];

// The kernel guest is single-threaded. Its fixed block pool lives in private
// zero-filled RAM, so building the socket service never copies it on the stack.
pub struct Blocks<const N: usize> {
    data: super::FileBacking<[Block; N]>,
    logical: [usize; N],
    next: [usize; N],
    // Released blocks reuse their inode link until the next allocation.
    released: usize,
    unused: usize,
    available: usize,
}
impl<const N: usize> Blocks<N> {
    pub fn new(data: super::FileBacking<[Block; N]>) -> Self {
        Self { data, logical: [NONE; N], next: [NONE; N], released: NONE, unused: 0, available: N }
    }
    // reserve checks the entire operation against available before taking blocks.
    fn take(&mut self, logical: usize, next: usize) -> usize {
        let index = if self.released != NONE {
            let index = self.released;
            self.released = self.next[index];
            index
        } else {
            let index = self.unused;
            self.unused += 1;
            index
        };
        self.available -= 1;
        self.logical[index] = logical;
        self.next[index] = next;
        for byte in &self.data[index] { byte.store(0, Relaxed); }
        index
    }
    fn release(&mut self, index: usize) -> usize {
        self.available += 1;
        let next = core::mem::replace(&mut self.next[index], self.released);
        self.released = index;
        next
    }
}
pub struct TemporaryFile {
    name: [u8; 192],
    name_len: usize,
    pub mode: u32,
    pub fifo: Option<usize>,
    head: usize,
    length: usize,
    pub modified: [i64; 2],
}
impl TemporaryFile {
    pub const fn empty() -> Self {
        Self { name: [0; 192], name_len: 0, mode: 0, fifo: None, head: NONE, length: 0, modified: [0; 2] }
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
        let mut link = &mut self.head;
        while *link != NONE && pool.logical[*link] < first {
            link = &mut pool.next[*link];
        }
        let mut index = core::mem::replace(link, NONE);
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
                    if pool.logical[index] == length / BLOCK {
                        for byte in &pool.data[index][tail..] { byte.store(0, Relaxed); }
                        break;
                    }
                    index = pool.next[index];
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
            while index != NONE && pool.logical[index] < logical { index = pool.next[index]; }
            let within = pos % BLOCK;
            let n = (BLOCK - within).min(count - copied);
            let dest = &mut out[copied..copied+n];
            if index != NONE && pool.logical[index] == logical {
                for (dst, src) in dest.iter_mut().zip(&pool.data[index][within..]) { *dst = src.load(Relaxed); }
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
        mut visit: impl FnMut(usize, &Block)) -> Result<(), i64> {
        let range = start / BLOCK..end.div_ceil(BLOCK);
        let mut needed = range.len();
        let mut index = self.head;
        while index != NONE && pool.logical[index] < range.end {
            if range.contains(&pool.logical[index]) { needed -= 1; }
            index = pool.next[index];
        }
        if needed > pool.available { return Err(-28); }

        let mut previous = NONE;
        let mut current = self.head;
        while current != NONE && pool.logical[current] < range.start {
            previous = current;
            current = pool.next[current];
        }
        for logical in range {
            if current == NONE || pool.logical[current] != logical {
                let free = pool.take(logical, current);
                if previous == NONE { self.head = free; } else { pool.next[previous] = free; }
                current = free;
            }
            visit(logical, &pool.data[current]);
            previous = current;
            current = pool.next[current];
        }
        self.length = self.length.max(end);
        Ok(())
    }
}

#[test]
fn pool_exhaustion_is_atomic_and_reused_blocks_hide_old_contents() {
    let mut blocks = Blocks::<2>::new(Box::new([const { [const { AtomicU8::new(0) }; BLOCK] }; 2]));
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
    let mut pool = Blocks::<2>::new(Box::new([const { [const { AtomicU8::new(0) }; BLOCK] }; 2]));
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
    assert_eq!(file.resize(&mut pool, usize::MAX), Err(-27));
    assert_eq!(file.len(), bytes.len());
}

#[test]
fn sparse_writes_in_reverse_order_preserve_holes() {
    let mut pool = Blocks::<2>::new(Box::new([const { [const { AtomicU8::new(0) }; BLOCK] }; 2]));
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
    let mut pool = Blocks::<3>::new(Box::new([const { [const { AtomicU8::new(0) }; BLOCK] }; 3]));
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
