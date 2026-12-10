// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

// Fixed storage per inode keeps creates and writes independent of allocation.
pub struct TemporaryFile {
    name: [u8; 69],
    name_len: usize,
    pub mode: u32,
    bytes: [u8; 8192],
    length: usize,
    pub modified: [i64; 2],
}
impl TemporaryFile {
    pub const fn empty() -> Self {
        Self { name: [0; 69], name_len: 0, mode: 0, bytes: [0; 8192], length: 0, modified: [0; 2] }
    }
    pub fn create(&mut self, name: &[u8], mode: u32) -> Result<(), i64> {
        if name.is_empty() || name.len() > self.name.len() { return Err(-36); }
        *self = Self::empty();
        self.name[..name.len()].copy_from_slice(name);
        self.name_len = name.len();
        self.mode = mode;
        Ok(())
    }
    pub fn name(&self) -> &[u8] { &self.name[..self.name_len] }
    pub fn unlink(&mut self) { self.name_len = 0; }
    pub fn clear_contents(&mut self) {
        self.bytes[..self.length].fill(0);
        self.length = 0;
    }
    pub fn contents(&self) -> &[u8] { &self.bytes[..self.length] }
    pub fn write(&mut self, start: usize, data: &[u8]) -> Result<(), i64> {
        let end = start.checked_add(data.len()).ok_or(-27)?;
        self.bytes.get_mut(start..end).ok_or(-27)?.copy_from_slice(data);
        self.length = self.length.max(end);
        Ok(())
    }
}
