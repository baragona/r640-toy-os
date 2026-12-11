// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
use super::Page;
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};

// The manager grants two ordinary IPC pages exclusively to this connection.
// Both kernel services use the stream format for their full lifetime.
const CAPACITY: usize = super::FRAME_CAPACITY;
const _: () = assert!(CAPACITY.is_power_of_two() && CAPACITY <= super::MAX_FRAME);
const LISTENING: u8 = 1;
const CONNECTING: u8 = 2;
const READ_CLOSED: u8 = 4;
const WRITE_CLOSED: u8 = 8;
const ACCEPTED: u8 = 16;

#[derive(Debug, PartialEq)]
pub enum StreamError { WouldBlock, BrokenPipe, InvalidCursor }

#[derive(Debug, PartialEq)]
pub enum ConnectError { Refused, AlreadyConnected }

pub struct Stream<'a> { pub own: &'a Page, pub peer: &'a Page }
impl Stream<'_> {
    /// The service holding the listener publishes readiness after bind/listen.
    /// The manager grants this pair for exactly one destination and connection.
    pub fn set_listening(&self, listening: bool) {
        if listening { self.own.stream_flags.fetch_or(LISTENING, Release); }
        else { self.own.stream_flags.fetch_and(!LISTENING, Release); }
    }

    /// A successful call queues a connection. Data written before accept stays
    /// in the bounded ring. The pair stays dedicated until both VMs release it.
    pub fn connect(&self) -> Result<(), ConnectError> {
        if self.own.stream_flags.load(Relaxed) & CONNECTING != 0 { return Err(ConnectError::AlreadyConnected); }
        let flags = self.peer_flags();
        if flags & (LISTENING | READ_CLOSED | ACCEPTED) != LISTENING {
            return Err(ConnectError::Refused);
        }
        self.own.stream_flags.fetch_or(CONNECTING, Release);
        Ok(())
    }

    pub fn accept_pending(&self) -> bool {
        self.own.stream_flags.load(Relaxed) & (LISTENING | ACCEPTED) == LISTENING
            && self.peer.stream_flags.load(Acquire) & CONNECTING != 0
    }

    pub fn accept(&self) -> bool {
        self.accept_pending() && self.own.stream_flags.fetch_or(ACCEPTED, Release) & ACCEPTED == 0
    }

    fn peer_flags(&self) -> u8 {
        if self.peer.writer_closed.load(Acquire) != 0 { READ_CLOSED | WRITE_CLOSED }
        else { self.peer.stream_flags.load(Acquire) }
    }

    fn available(&self, consumed: u32) -> Result<usize, StreamError> {
        let n = self.peer.published.load(Acquire).wrapping_sub(consumed) as usize;
        if n > CAPACITY { return Err(StreamError::InvalidCursor); }
        Ok(n)
    }

    fn room(&self, written: u32) -> Result<usize, StreamError> {
        let used = written.wrapping_sub(self.peer.acknowledged.load(Acquire)) as usize;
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
        let peer = self.peer_flags();
        let eof = peer & WRITE_CLOSED != 0;
        let read_closed = self.own.stream_flags.load(Relaxed) & READ_CLOSED != 0;
        let write_closed = self.own.stream_flags.load(Relaxed) & WRITE_CLOSED != 0;
        let broken = peer & READ_CLOSED != 0;
        let Ok(available) = self.available(self.own.acknowledged.load(Relaxed)) else { return ERR; };
        let Ok(room) = self.room(self.own.published.load(Relaxed)) else { return ERR; };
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
        if self.own.stream_flags.load(Relaxed) & WRITE_CLOSED != 0 || self.peer_flags() & READ_CLOSED != 0 {
            return Err(StreamError::BrokenPipe);
        }
        let start = self.own.published.load(Relaxed);
        let room = self.room(start)?;
        if room == 0 { return Err(StreamError::WouldBlock); }
        let count = bytes.len().min(room);
        for (i, &byte) in bytes[..count].iter().enumerate() {
            self.own.payload[(start as usize + i) % CAPACITY].store(byte, Relaxed);
        }
        self.own.published.store(start.wrapping_add(count as u32), Release);
        Ok(count)
    }

    pub fn read(&self, out: &mut [u8], peek: bool) -> Result<usize, StreamError> {
        if out.is_empty() || self.own.stream_flags.load(Relaxed) & READ_CLOSED != 0 { return Ok(0); }
        // Observing shutdown must also make the final publication visible.
        let closed = self.peer_flags() & WRITE_CLOSED != 0;
        let start = self.own.acknowledged.load(Relaxed);
        let available = self.available(start)?;
        if available == 0 && !closed { return Err(StreamError::WouldBlock); }
        let count = available.min(out.len());
        for (i, byte) in out[..count].iter_mut().enumerate() {
            *byte = self.peer.payload[(start as usize + i) % CAPACITY].load(Relaxed);
        }
        if !peek { self.own.acknowledged.store(start.wrapping_add(count as u32), Release); }
        Ok(count)
    }

    pub fn shutdown_write(&self) { self.own.stream_flags.fetch_or(WRITE_CLOSED, Release); }
    pub fn shutdown_read(&self) { self.own.stream_flags.fetch_or(READ_CLOSED, Release); }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_io_wraparound_peek_and_half_close() {
        let (first, second) = (Page::empty(), Page::empty());
        let a = Stream { own: &first, peer: &second };
        let b = Stream { own: &second, peer: &first };
        first.published.store(u32::MAX - 1, Relaxed);
        second.acknowledged.store(u32::MAX - 1, Relaxed);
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
        let (first, second) = (Page::empty(), Page::empty());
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
        let (first, second) = (Page::empty(), Page::empty());
        let client = Stream { own: &first, peer: &second };
        let server = Stream { own: &second, peer: &first };
        assert_eq!(client.connect(), Err(ConnectError::Refused));
        server.set_listening(true);
        assert!(!server.accept_pending());
        client.connect().unwrap();
        client.write(b"PING").unwrap();
        assert!(server.accept_pending());
        assert!(server.accept());
        server.set_listening(true);
        assert!(!server.accept());
        server.set_listening(false);
        assert!(!server.accept_pending());
        assert_eq!(client.connect(), Err(ConnectError::AlreadyConnected));
        let mut request = [0; 4];
        assert_eq!(server.read(&mut request, false), Ok(4));
        assert_eq!(&request, b"PING");
    }

    #[test]
    fn readiness_tracks_credit_data_and_independent_shutdown() {
        let (first, second) = (Page::empty(), Page::empty());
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
        second.acknowledged.store(123456, Relaxed);
        assert_eq!(a.readiness(), 8);
    }

    #[test]
    fn rejects_out_of_range_peer_cursors() {
        let (own, peer) = (Page::empty(), Page::empty());
        let stream = Stream { own: &own, peer: &peer };
        peer.published.store(CAPACITY as u32 + 1, Relaxed);
        peer.acknowledged.store(1, Relaxed);
        assert_eq!(stream.read(&mut [0], false), Err(StreamError::InvalidCursor));
        assert_eq!(stream.write(b"x"), Err(StreamError::InvalidCursor));
    }
}
