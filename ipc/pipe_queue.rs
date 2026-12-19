// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
//! Pipe EOF and nonblocking semantics over an owned byte ring.
use crate::byte_ring::ByteRing;

pub struct PipeQueue<const BYTES: usize>(ByteRing<BYTES>);

impl<const BYTES: usize> PipeQueue<BYTES> {
    pub const EMPTY: Self = Self(ByteRing::EMPTY);
    pub fn discard(&self) { self.0.discard(); }

    pub fn read_pipe(&self, dst: &mut [u8], has_writer: bool) -> Result<usize, i64> {
        let n = self.0.reader().read(dst, false).map_err(|_| -5i64)?;
        if n == 0 && has_writer && !dst.is_empty() { return Err(-11); }
        Ok(n)
    }

    pub fn write_pipe(&self, bytes: &[u8]) -> Result<usize, i64> {
        match self.0.writer().write_all(bytes) {
            Ok(true) => Ok(bytes.len()),
            Ok(false) => Err(-11),
            Err(_) => Err(-5),
        }
    }
}

// Descriptor owners supply liveness. Buffered bytes survive the last writer.
impl<const BYTES: usize> PipeQueue<BYTES> {
    pub fn is_readable(&self) -> Option<bool> {
        Some(self.0.reader().available().ok()? != 0)
    }

    pub fn is_writable(&self) -> Option<bool> {
        Some(self.0.writer().room().ok()? != 0)
    }

    pub fn poll_reader(&self, has_writer: bool) -> Option<u32> {
        const POLLHUP: u32 = 16;
        Some(u32::from(self.is_readable()?) | if has_writer { 0 } else { POLLHUP })
    }

    pub fn poll_writer(&self) -> Option<u32> {
        const POLLOUT: u32 = 4;
        Some(if self.is_writable()? { POLLOUT } else { 0 })
    }
}

#[test]
fn hangup_preserves_buffered_bytes_until_eof() {
    let pipe = PipeQueue::<3>::EMPTY;
    let mut dst = [0; 3];
    assert_eq!(pipe.read_pipe(&mut dst, true), Err(-11));
    assert_eq!(pipe.poll_reader(true), Some(0));
    assert_eq!(pipe.write_pipe(b"abc"), Ok(3));
    assert_eq!(pipe.poll_writer(), Some(0));
    assert_eq!(pipe.poll_reader(false), Some(17));
    assert_eq!(pipe.read_pipe(&mut dst, false), Ok(3));
    assert_eq!(&dst, b"abc");
    assert_eq!(pipe.poll_writer(), Some(4));
    assert_eq!(pipe.poll_reader(false), Some(16));
    assert_eq!(pipe.read_pipe(&mut dst, false), Ok(0));
}
