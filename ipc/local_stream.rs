// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering::{Acquire, Relaxed, Release}};

// One page per endpoint, writable only by its owner. A kernel's socket
// service serializes access to each endpoint. Credits and byte counts wrap
// modulo 2^32, while a live connection holds at most CAPACITY unread bytes.
const CAPACITY: usize = 2048;
#[repr(C, align(4096))]
pub struct StreamPage {
    listening: AtomicBool,
    connecting: AtomicBool,
    written: AtomicU32,
    consumed: AtomicU32,
    write_closed: AtomicBool,
    read_closed: AtomicBool,
    data: [AtomicU8; CAPACITY],
}
const _: () = assert!(size_of::<StreamPage>() == 4096 && CAPACITY.is_power_of_two());

impl StreamPage {
    pub const fn new() -> Self {
        Self {
            listening: AtomicBool::new(false), connecting: AtomicBool::new(false),
            written: AtomicU32::new(0), consumed: AtomicU32::new(0),
            write_closed: AtomicBool::new(false), read_closed: AtomicBool::new(false),
            data: [const { AtomicU8::new(0) }; CAPACITY],
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum StreamError { WouldBlock, BrokenPipe, InvalidCursor }

#[derive(Debug, PartialEq)]
pub enum ConnectError { Refused, AlreadyConnected }

pub struct Stream<'a> { pub own: &'a StreamPage, pub peer: &'a StreamPage }
impl Stream<'_> {
    /// The service holding the listener publishes readiness after bind/listen.
    /// The manager grants this pair for exactly one destination and connection.
    pub fn set_listening(&self, listening: bool) {
        self.own.listening.store(listening, Release);
    }

    /// A successful call queues a connection. Data written before accept stays
    /// in the bounded ring. The pair stays dedicated until both VMs release it.
    pub fn connect(&self) -> Result<(), ConnectError> {
        if self.own.connecting.load(Relaxed) { return Err(ConnectError::AlreadyConnected); }
        if !self.peer.listening.load(Acquire) || self.peer.read_closed.load(Acquire) {
            return Err(ConnectError::Refused);
        }
        self.own.connecting.store(true, Release);
        Ok(())
    }

    pub fn accept_pending(&self) -> bool {
        self.own.listening.load(Relaxed) && self.peer.connecting.load(Acquire)
    }

    fn available(&self, consumed: u32) -> Result<usize, StreamError> {
        let n = self.peer.written.load(Acquire).wrapping_sub(consumed) as usize;
        if n > CAPACITY { return Err(StreamError::InvalidCursor); }
        Ok(n)
    }

    fn room(&self, written: u32) -> Result<usize, StreamError> {
        let used = written.wrapping_sub(self.peer.consumed.load(Acquire)) as usize;
        CAPACITY.checked_sub(used).ok_or(StreamError::InvalidCursor)
    }

    /// Linux poll/epoll event bits for a connected stream. A peer's
    /// half-close wakes readers even after the final bytes have been drained.
    pub fn readiness(&self) -> u32 {
        const IN: u32 = 1;
        const OUT: u32 = 4;
        const ERR: u32 = 8;
        const HUP: u32 = 16;
        const RDHUP: u32 = 0x2000;
        let eof = self.peer.write_closed.load(Acquire);
        let read_closed = self.own.read_closed.load(Relaxed);
        let write_closed = self.own.write_closed.load(Relaxed);
        let broken = self.peer.read_closed.load(Acquire);
        let Ok(available) = self.available(self.own.consumed.load(Relaxed)) else { return ERR; };
        let Ok(room) = self.room(self.own.written.load(Relaxed)) else { return ERR; };
        let mut events = 0;
        if available != 0 || eof || read_closed { events |= IN; }
        if eof { events |= RDHUP; }
        if !write_closed && !broken && room != 0 { events |= OUT; }
        if broken && !write_closed { events |= ERR; }
        if (eof || read_closed) && (write_closed || broken) { events |= HUP; }
        events
    }

    pub fn write(&self, bytes: &[u8]) -> Result<usize, StreamError> {
        if bytes.is_empty() { return Ok(0); }
        if self.own.write_closed.load(Relaxed) || self.peer.read_closed.load(Acquire) {
            return Err(StreamError::BrokenPipe);
        }
        let start = self.own.written.load(Relaxed);
        let room = self.room(start)?;
        if room == 0 { return Err(StreamError::WouldBlock); }
        let count = bytes.len().min(room);
        for (i, &byte) in bytes[..count].iter().enumerate() {
            self.own.data[(start as usize + i) % CAPACITY].store(byte, Relaxed);
        }
        self.own.written.store(start.wrapping_add(count as u32), Release);
        Ok(count)
    }

    pub fn read(&self, out: &mut [u8], peek: bool) -> Result<usize, StreamError> {
        if out.is_empty() || self.own.read_closed.load(Relaxed) { return Ok(0); }
        // Observing shutdown must also make the final publication visible.
        let closed = self.peer.write_closed.load(Acquire);
        let start = self.own.consumed.load(Relaxed);
        let available = self.available(start)?;
        if available == 0 && !closed { return Err(StreamError::WouldBlock); }
        let count = available.min(out.len());
        for (i, byte) in out[..count].iter_mut().enumerate() {
            *byte = self.peer.data[(start as usize + i) % CAPACITY].load(Relaxed);
        }
        if !peek { self.own.consumed.store(start.wrapping_add(count as u32), Release); }
        Ok(count)
    }

    pub fn shutdown_write(&self) { self.own.write_closed.store(true, Release); }
    pub fn shutdown_read(&self) { self.own.read_closed.store(true, Release); }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_io_wraparound_peek_and_half_close() {
        let (first, second) = (StreamPage::new(), StreamPage::new());
        let a = Stream { own: &first, peer: &second };
        let b = Stream { own: &second, peer: &first };
        first.written.store(u32::MAX - 1, Relaxed);
        second.consumed.store(u32::MAX - 1, Relaxed);
        assert_eq!(a.write(&[9; CAPACITY + 1]), Ok(CAPACITY));
        assert_eq!(a.write(b"!"), Err(StreamError::WouldBlock));
        let mut prefix = [0; 3];
        assert_eq!(b.read(&mut prefix, true), Ok(3));
        assert_eq!(prefix, [9; 3]);
        assert_eq!(a.write(b"!"), Err(StreamError::WouldBlock));
        assert_eq!(b.read(&mut prefix, false), Ok(3));
        assert_eq!(a.write(b"abcd"), Ok(3));
        a.shutdown_write();
        let mut data = [0; CAPACITY];
        assert_eq!(b.read(&mut data, false), Ok(CAPACITY));
        assert_eq!(&data[CAPACITY-3..], b"abc");
        assert_eq!(b.read(&mut prefix, false), Ok(0));
        assert_eq!(b.write(b"response"), Ok(8));
        a.shutdown_read();
        assert_eq!(b.write(b"x"), Err(StreamError::BrokenPipe));
    }

    #[test]
    fn concurrent_reader_drains_the_last_write_before_eof() {
        let (first, second) = (StreamPage::new(), StreamPage::new());
        let input: Vec<_> = (0..65_537usize).map(|i| (i % 251) as u8).collect();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let tx = Stream { own: &first, peer: &second };
                let mut remaining = input.as_slice();
                while !remaining.is_empty() {
                    match tx.write(&remaining[..remaining.len().min(317)]) {
                        Ok(n) => remaining = &remaining[n..],
                        Err(StreamError::WouldBlock) => std::thread::yield_now(),
                        error => panic!("unexpected write result {error:?}"),
                    }
                }
                tx.shutdown_write();
            });
            let rx = Stream { own: &second, peer: &first };
            let mut received = Vec::new();
            let mut chunk = [0; 173];
            loop {
                match rx.read(&mut chunk, false) {
                    Ok(0) => break,
                    Ok(n) => received.extend_from_slice(&chunk[..n]),
                    Err(StreamError::WouldBlock) => std::thread::yield_now(),
                    error => panic!("unexpected read result {error:?}"),
                }
            }
            assert_eq!(received, input);
        });
    }

    #[test]
    fn connection_request_can_queue_data_before_accept() {
        let (first, second) = (StreamPage::new(), StreamPage::new());
        let client = Stream { own: &first, peer: &second };
        let server = Stream { own: &second, peer: &first };
        assert_eq!(client.connect(), Err(ConnectError::Refused));
        server.set_listening(true);
        assert!(!server.accept_pending());
        client.connect().unwrap();
        client.write(b"PING").unwrap();
        assert!(server.accept_pending());
        server.set_listening(false);
        assert!(!server.accept_pending());
        assert_eq!(client.connect(), Err(ConnectError::AlreadyConnected));
        let mut request = [0; 4];
        assert_eq!(server.read(&mut request, false), Ok(4));
        assert_eq!(&request, b"PING");
    }

    #[test]
    fn readiness_tracks_credit_data_and_independent_shutdown() {
        let (first, second) = (StreamPage::new(), StreamPage::new());
        let a = Stream { own: &first, peer: &second };
        let b = Stream { own: &second, peer: &first };
        assert_eq!(a.readiness(), 4);
        a.write(&[0; CAPACITY]).unwrap();
        assert_eq!(a.readiness(), 0);
        assert_eq!(b.readiness(), 1 | 4);
        b.read(&mut [0], false).unwrap();
        assert_eq!(a.readiness(), 4);
        a.shutdown_write();
        assert_eq!(b.readiness(), 1 | 4 | 0x2000);
        b.read(&mut [0; CAPACITY], false).unwrap();
        assert_eq!(b.readiness(), 1 | 4 | 0x2000);
        a.shutdown_read();
        assert_eq!(b.readiness(), 1 | 8 | 16 | 0x2000);
        second.consumed.store(123456, Relaxed);
        assert_eq!(a.readiness(), 8);
    }

    #[test]
    fn rejects_out_of_range_peer_cursors() {
        let (own, peer) = (StreamPage::new(), StreamPage::new());
        let stream = Stream { own: &own, peer: &peer };
        peer.written.store(CAPACITY as u32 + 1, Relaxed);
        peer.consumed.store(1, Relaxed);
        assert_eq!(stream.read(&mut [0], false), Err(StreamError::InvalidCursor));
        assert_eq!(stream.write(b"x"), Err(StreamError::InvalidCursor));
    }
}
