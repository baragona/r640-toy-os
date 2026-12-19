// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
//! Pipe EOF and nonblocking semantics over an owned byte ring.
use toy_ipc::byte_ring::{ByteRing, RingReader, RingWriter};

pub(crate) struct PipeQueue<const BYTES: usize>(ByteRing<BYTES>);

impl<const BYTES: usize> PipeQueue<BYTES> {
    pub(crate) const EMPTY: Self = Self(ByteRing::EMPTY);
    pub(crate) fn discard(&self) { self.0.discard(); }
    pub(crate) fn reader(&self) -> RingReader<'_> { self.0.reader() }
    pub(crate) fn writer(&self) -> RingWriter<'_, 1> { self.0.writer() }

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
