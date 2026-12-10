// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

// Allocate file data from a fixed block pool. A PID or password file costs
// one block, and each inode can still grow to the original 8 KiB limit.
pub(crate) const BLOCK: usize = 512;
const FILE_BLOCKS: usize = 8192 / BLOCK;
const NONE: u8 = u8::MAX;
use core::sync::atomic::{AtomicU8, Ordering::Relaxed};
pub(crate) type Block = [AtomicU8; BLOCK];

// The kernel guest is single-threaded. Its fixed block pool lives in private
// zero-filled RAM, so building the socket service never copies it on the stack.
#[cfg(not(test))]
use crate::link::TEMPORARY_BLOCKS as DATA;

pub struct Blocks<const N: usize> {
    #[cfg(test)]
    data: [Block; N],
    used: [bool; N],
}
impl<const N: usize> Blocks<N> {
    pub const fn new() -> Self {
        assert!(N <= NONE as usize);
        #[cfg(not(test))]
        assert!(N == DATA.len());
        Self {
            #[cfg(test)]
            data: [const { [const { AtomicU8::new(0) }; BLOCK] }; N],
            used: [false; N]
        }
    }
    fn data(&self) -> &[Block] {
        #[cfg(test)]
        { &self.data }
        #[cfg(not(test))]
        { &DATA }
    }
}
pub struct TemporaryFile {
    name: [u8; 108],
    name_len: usize,
    pub mode: u32,
    pub fifo: Option<usize>,
    blocks: [u8; FILE_BLOCKS],
    length: usize,
    pub modified: [i64; 2],
}
impl TemporaryFile {
    pub const fn empty() -> Self {
        Self { name: [0; 108], name_len: 0, mode: 0, fifo: None, blocks: [NONE; FILE_BLOCKS], length: 0, modified: [0; 2] }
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
    pub fn unlink(&mut self) { self.name_len = 0; }
    pub fn clear_contents<const N: usize>(&mut self, pool: &mut Blocks<N>) {
        for index in &mut self.blocks {
            if *index != NONE {
                pool.used[*index as usize] = false;
                *index = NONE;
            }
        }
        self.length = 0;
    }
    pub fn len(&self) -> usize { self.length }
    pub fn read<const N: usize>(&self, pool: &Blocks<N>, offset: usize, out: &mut [u8]) -> usize {
        let count = self.length.saturating_sub(offset).min(out.len());
        for (pos, dest) in (offset..).zip(&mut out[..count]) {
            let index = self.blocks[pos / BLOCK];
            *dest = if index == NONE { 0 } else { pool.data()[index as usize][pos % BLOCK].load(Relaxed) };
        }
        count
    }
    pub fn write<const N: usize>(&mut self, pool: &mut Blocks<N>, start: usize, data: &[u8]) -> Result<(), i64> {
        if data.is_empty() { return Ok(()); }
        let end = start.checked_add(data.len()).filter(|&n| n <= FILE_BLOCKS * BLOCK).ok_or(-27)?;
        let touched = &mut self.blocks[start / BLOCK..end.div_ceil(BLOCK)];
        let needed = touched.iter().filter(|&&index| index == NONE).count();
        if needed > pool.used.iter().filter(|&&used| !used).count() { return Err(-28); }
        for index in touched.iter_mut().filter(|index| **index == NONE) {
            let free = pool.used.iter().position(|&used| !used).ok_or(-28)?;
            *index = u8::try_from(free).map_err(|_| -28)?;
            pool.used[free] = true;
            for byte in &pool.data()[free] { byte.store(0, Relaxed); }
        }
        for (pos, &byte) in (start..end).zip(data) {
            pool.data()[self.blocks[pos / BLOCK] as usize][pos % BLOCK].store(byte, Relaxed);
        }
        self.length = self.length.max(end);
        Ok(())
    }
}

#[test]
fn pool_exhaustion_is_atomic_and_reused_blocks_hide_old_contents() {
    let mut blocks = Blocks::<2>::new();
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
