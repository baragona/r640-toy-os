// SPDX-License-Identifier: GPL-2.0-only
// Named pipes: a bounded FIFO buffer with Linux read/write semantics for mkfifo files.
#![forbid(unsafe_code)]

// Each request fits in the pipe, so a single service endpoint write stays atomic.
const CAPACITY: usize = 4096; // Linux PIPE_BUF
pub(super) struct NamedPipe {
    queue: toy_ipc::pipe_queue::PipeQueue<CAPACITY>,
    reserved: bool,
    pub opened: [u64; 2],
}

impl NamedPipe {
    pub(crate) const fn new() -> Self { Self { queue: toy_ipc::pipe_queue::PipeQueue::EMPTY, reserved: false, opened: [0; 2] } }

    pub(super) fn reserve(&mut self) -> bool {
        !core::mem::replace(&mut self.reserved, true)
    }

    pub(crate) fn read(&mut self, dst: &mut [u8], has_writer: bool) -> Result<usize, i64> {
        self.queue.read_pipe(dst, has_writer)
    }

    pub(crate) fn write(&mut self, bytes: &[u8], has_reader: bool) -> Result<usize, i64> {
        if !bytes.is_empty() && !has_reader { return Err(-32); }
        self.queue.write_pipe(bytes)
    }

    pub(crate) fn readable(&self) -> bool { self.queue.is_readable() == Some(true) }
    pub(crate) fn writable(&self) -> bool { self.queue.is_writable() == Some(true) }
    pub(crate) fn clear(&mut self) {
        self.queue.discard();
        self.opened = [0; 2];
        self.reserved = false;
    }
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
