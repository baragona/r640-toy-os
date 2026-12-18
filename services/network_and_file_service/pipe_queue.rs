// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
//! Service-owned byte storage for pipes and local socket descriptions.
use toy_ipc::byte_ring::{RingReader, RingWriter};
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering::Relaxed};
pub(crate) struct PipeQueue<const BYTES: usize> {
    bytes: [AtomicU8; BYTES],
    head: AtomicU32,
    cursor: AtomicU32,
}
impl<const BYTES: usize> PipeQueue<BYTES> {
    pub(crate) const EMPTY: Self = Self {
        bytes: [const { AtomicU8::new(0) }; BYTES],
        head: AtomicU32::new(0), cursor: AtomicU32::new(0),
    };
    pub(crate) fn discard(&self) { self.cursor.store(self.head.load(Relaxed), Relaxed); }
    pub(crate) fn reader(&self) -> RingReader<'_> {
        RingReader { bytes: &self.bytes, head: &self.head, cursor: &self.cursor }
    }
    pub(crate) fn writer(&self) -> RingWriter<'_, 1> {
        RingWriter { bytes: &self.bytes, head: &self.head, readers: [&self.cursor] }
    }

    pub(crate) fn read_pipe(&self, dst: &mut [u8], has_writer: bool) -> Result<usize, i64> {
        let n = self.reader().read(dst, false).map_err(|_| -5i64)?;
        if n == 0 && has_writer && !dst.is_empty() { return Err(-11); }
        Ok(n)
    }

    pub(crate) fn write_pipe(&self, bytes: &[u8]) -> Result<usize, i64> {
        match self.writer().write_all(bytes) {
            Ok(true) => Ok(bytes.len()),
            Ok(false) => Err(-11),
            Err(_) => Err(-5),
        }
    }
}
