// SPDX-License-Identifier: GPL-2.0-only
// Named pipes: a bounded FIFO buffer with Linux read/write semantics for mkfifo files.
#![forbid(unsafe_code)]

// Each request fits in the pipe, so a single service endpoint write stays atomic.
const CAPACITY: usize = 4096; // Linux PIPE_BUF
pub(super) struct NamedPipe {
    queue: crate::pipe_queue::PipeQueue<CAPACITY>,
    pub opened: [u64; 2],
}

impl NamedPipe {
    pub const fn new() -> Self { Self { queue: crate::pipe_queue::PipeQueue::EMPTY, opened: [0; 2] } }

    pub fn read(&mut self, dst: &mut [u8], has_writer: bool) -> Result<usize, i64> {
        self.queue.read_pipe(dst, has_writer)
    }

    pub fn write(&mut self, bytes: &[u8], has_reader: bool) -> Result<usize, i64> {
        if !bytes.is_empty() && !has_reader { return Err(-32); }
        self.queue.write_pipe(bytes)
    }

    pub fn readable(&self) -> bool { self.queue.reader().available().is_ok_and(|n| n != 0) }
    pub fn writable(&self) -> bool { self.queue.writer().room().is_ok_and(|n| n != 0) }
    pub fn clear(&mut self) { self.queue.discard(); }
}

#[test]
fn fifo_wrap_preserves_atomic_writes_and_eof() {
    let mut pipe = NamedPipe::new();
    assert_eq!(pipe.write(&[1; CAPACITY], true), Ok(CAPACITY));
    assert!(!pipe.writable());
    assert_eq!(pipe.read(&mut [0; CAPACITY - 2], true), Ok(CAPACITY - 2));
    assert_eq!(pipe.write(&[2; CAPACITY - 1], true), Err(-11));
    assert_eq!(pipe.write(b"xy", true), Ok(2));
    let mut out = [0; 4];
    assert_eq!(pipe.read(&mut out, false), Ok(4));
    assert_eq!(out, [1, 1, b'x', b'y']);
    assert_eq!(pipe.read(&mut out, true), Err(-11));
    assert_eq!(pipe.read(&mut out, false), Ok(0));
    assert_eq!(pipe.write(b"x", false), Err(-32));
    assert_eq!(pipe.write(b"", false), Ok(0));
    assert_eq!(pipe.write(b"old", true), Ok(3));
    pipe.clear();
    assert!(!pipe.readable());
}
