// SPDX-License-Identifier: GPL-2.0-only
// Named pipes: a bounded FIFO buffer with Linux read/write semantics for mkfifo files.
#![forbid(unsafe_code)]

// Each request fits in the pipe, so a single service endpoint write stays atomic.
const CAPACITY: usize = 4096; // Linux PIPE_BUF
pub(super) struct NamedPipe {
    bytes: [u8; CAPACITY],
    used: usize,
    pub opened: [u64; 2],
}

impl NamedPipe {
    pub const fn new() -> Self { Self { bytes: [0; CAPACITY], used: 0, opened: [0; 2] } }

    pub fn read(&mut self, dst: &mut [u8], has_writer: bool) -> Result<usize, i64> {
        if self.used == 0 && has_writer && !dst.is_empty() { return Err(-11); }
        let n = dst.len().min(self.used);
        dst[..n].copy_from_slice(&self.bytes[..n]);
        self.bytes.copy_within(n..self.used, 0);
        self.used -= n;
        Ok(n)
    }

    pub fn write(&mut self, bytes: &[u8], has_reader: bool) -> Result<usize, i64> {
        if bytes.is_empty() { return Ok(0); }
        if !has_reader { return Err(-32); }
        let end = self.used.checked_add(bytes.len()).filter(|&n| n <= CAPACITY).ok_or(-11i64)?;
        self.bytes[self.used..end].copy_from_slice(bytes);
        self.used = end;
        Ok(bytes.len())
    }

    pub fn readable(&self) -> bool { self.used != 0 }
    pub fn writable(&self) -> bool { self.used < CAPACITY }
    pub fn clear(&mut self) { self.used = 0; }
}
