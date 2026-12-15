// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
use super::{Page, lane::{Producer, Consumer}};
use core::sync::atomic::{AtomicU8, AtomicU32};
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};

// The manager grants two ordinary IPC pages exclusively to this service pair.
// Both kernel services use the stream format for their full lifetime.
// Pack whole rings into the frame, then use the page tail for the overflow.
// Power-of-two lengths preserve the index when a u32 cursor wraps.
pub(super) const EXTRA_LANES: usize = super::budget(option_env!("EXTRA_STREAM_LANES"), 2, 16);
const _: () = assert!(EXTRA_LANES >= 2);
// Keep the page grant fixed. More concurrent clients trade burst size for lanes.
pub(super) const EXTRA_CAPACITY: usize = match EXTRA_LANES { 2..=4 => 512, 5..=8 => 256, _ => 128 };
const _: () = assert!(EXTRA_CAPACITY.is_power_of_two());
// Keep room for two 128-byte records on the primary connection. Otherwise
// two peers writing before reading can fill both directions during setup.
const CAPACITY: usize = match EXTRA_LANES { 2..=3 => 1024, 4 => 512, _ => 256 };
const FRAME_LANES: usize = (super::FRAME_CAPACITY - CAPACITY) / EXTRA_CAPACITY;
pub(super) const TAIL_BYTES: usize = EXTRA_LANES.saturating_sub(FRAME_LANES) * EXTRA_CAPACITY;
const _: () = assert!(CAPACITY.is_power_of_two() && CAPACITY <= super::MAX_FRAME);
const LISTENING: u8 = 1;
const CONNECTING: u8 = 2;
const READ_CLOSED: u8 = 4;
const WRITE_CLOSED: u8 = 8;
const ACCEPTED: u8 = 16;
const RELEASED: u8 = 32;
const GENERATION: u8 = 64;

#[derive(Debug, PartialEq)]
pub enum StreamError { WouldBlock, BrokenPipe, InvalidCursor }

#[derive(Debug, PartialEq)]
pub enum ConnectError { Refused, AlreadyConnected, Closing }

// Each connection owns separate data, cursors, shutdown and generation bits.
#[repr(C)]
pub(super) struct RingCursors {
    published: AtomicU32,
    acknowledged: AtomicU32,
    flags: AtomicU8,
}
impl RingCursors {
    pub(super) const fn new() -> Self {
        Self {
            published: AtomicU32::new(0), acknowledged: AtomicU32::new(0),
            flags: AtomicU8::new(0),
        }
    }
}

struct End<'a> {
    published: &'a AtomicU32,
    acknowledged: &'a AtomicU32,
    stream_flags: &'a AtomicU8,
    payload: &'a [AtomicU8],
}
#[derive(Clone, Copy, PartialEq)]
pub struct Lane(usize);
impl Lane {
    pub const COUNT: usize = 1 + EXTRA_LANES;
    pub fn all() -> [Self; Self::COUNT] { core::array::from_fn(Self) }
    pub fn index(self) -> usize { self.0 }
}

pub struct Stream<'a> { own: End<'a>, peer: End<'a>, control: Option<&'a super::region::Control> }
impl<'a> Stream<'a> {
    pub fn new(own: &'a Page, peer: &'a Page) -> Self {
        fn end(p: &Page) -> End<'_> {
            End { published: &p.published, acknowledged: &p.acknowledged,
                stream_flags: &p.stream_flags, payload: &p.payload[..CAPACITY] }
        }
        Self { own: end(own), peer: end(peer), control: None }
    }

    pub fn on(own: &'a Page, peer: &'a Page, lane: Lane) -> Self {
        let Some(index) = lane.index().checked_sub(1) else { return Self::new(own, peer); };
        fn end(p: &Page, index: usize) -> End<'_> {
            let r = &p.extra_streams[index];
            let (storage, start) = if index < FRAME_LANES {
                (&p.payload[..], CAPACITY + index * EXTRA_CAPACITY)
            } else {
                (&p.stream_tail[..], (index - FRAME_LANES) * EXTRA_CAPACITY)
            };
            let payload = &storage[start..start + EXTRA_CAPACITY];
            End { published: &r.published, acknowledged: &r.acknowledged,
                stream_flags: &r.flags, payload }
        }
        Self { own: end(own, index), peer: end(peer, index), control: None }
    }

    pub fn with_control(mut self, control: &'a super::region::Control) -> Self {
        self.control = Some(control);
        self
    }

    pub fn revoked(&self) -> bool { self.control.is_some_and(|page| !page.pair_live()) }

    pub fn set_listening(&self, listening: bool) {
        if listening { self.own.stream_flags.fetch_or(LISTENING, Release); }
        else { self.own.stream_flags.fetch_and(!LISTENING, Release); }
    }

    // Only the final descriptor close releases an endpoint. A half-close or
    // shutdown(SHUT_RDWR) still leaves the application holding its descriptor.
    pub fn release(&self) {
        self.own.stream_flags.fetch_or(READ_CLOSED | WRITE_CLOSED | RELEASED, Release);
    }

    // The accepting service changes generation once both sides release. It
    // cannot advance again until the client echoes that bit on a new connect.
    // Each side discards unread input before publishing the new generation,
    // keeping both cursors monotonic and writing only its own page.
    pub fn rearm(&self) {
        let own = self.own.stream_flags.load(Relaxed);
        if own & (ACCEPTED | RELEASED) != (ACCEPTED | RELEASED) { return; }
        let peer = self.peer_flags();
        if peer & RELEASED == 0 || (own ^ peer) & GENERATION != 0 { return; }
        self.restart((own & (LISTENING | GENERATION)) ^ GENERATION);
    }

    fn restart(&self, flags: u8) {
        self.own.acknowledged.store(self.peer.published.load(Acquire), Relaxed);
        self.own.stream_flags.store(flags, Release);
    }

    pub fn closing(&self) -> bool {
        let own = self.own.stream_flags.load(Relaxed);
        let peer = self.peer_flags();
        own & (CONNECTING | RELEASED) == (CONNECTING | RELEASED)
            && peer & LISTENING != 0 && (own ^ peer) & GENERATION == 0
    }

    pub fn connect(&self) -> Result<(), ConnectError> {
        let own = self.own.stream_flags.load(Relaxed);
        let flags = self.peer_flags();
        // A grant has just one pair of rings. A reverse dial cannot take
        // them from a queued or accepted connection.
        if own & ACCEPTED != 0 || flags & CONNECTING != 0 { return Err(ConnectError::AlreadyConnected); }
        if own & CONNECTING != 0 {
            if own & RELEASED == 0 { return Err(ConnectError::AlreadyConnected); }
            if flags & LISTENING == 0 { return Err(ConnectError::Refused); }
            if (own ^ flags) & GENERATION == 0 { return Err(ConnectError::Closing); }
        }
        if flags & (LISTENING | READ_CLOSED | ACCEPTED) != LISTENING {
            return Err(ConnectError::Refused);
        }
        self.restart(CONNECTING | (flags & GENERATION) | (own & LISTENING));
        Ok(())
    }

    pub fn accept_pending(&self) -> bool {
        let own = self.own.stream_flags.load(Relaxed);
        let peer = self.peer_flags();
        own & (LISTENING | ACCEPTED | CONNECTING) == LISTENING && peer & CONNECTING != 0
            && (own ^ peer) & GENERATION == 0
    }

    pub fn accept(&self) -> bool {
        self.accept_pending() && self.own.stream_flags.fetch_or(ACCEPTED, Release) & ACCEPTED == 0
    }

    fn peer_flags(&self) -> u8 {
        if self.revoked() { READ_CLOSED | WRITE_CLOSED }
        else { self.peer.stream_flags.load(Acquire) }
    }

    fn outgoing(&self) -> Producer<'_, 1> {
        Producer { bytes: self.own.payload, head: self.own.published, readers: [self.peer.acknowledged] }
    }

    fn incoming(&self) -> Consumer<'_> {
        Consumer { bytes: self.peer.payload, head: self.peer.published, cursor: self.own.acknowledged }
    }

    pub(super) fn incoming_full(&self) -> bool {
        self.incoming().available() == Ok(self.peer.payload.len())
    }

    /// Linux poll/epoll event bits for a connected stream. A peer's
    /// half-close wakes readers even after the final bytes have been drained.
    pub fn readiness(&self) -> u32 {
        const IN: u32 = 1;
        const OUT: u32 = 4;
        const ERR: u32 = 8;
        const HUP: u32 = 16;
        const RDHUP: u32 = 0x2000;
        if self.revoked() { return IN | ERR | HUP | RDHUP; }
        let peer = self.peer_flags();
        let eof = peer & WRITE_CLOSED != 0;
        let read_closed = self.own.stream_flags.load(Relaxed) & READ_CLOSED != 0;
        let write_closed = self.own.stream_flags.load(Relaxed) & WRITE_CLOSED != 0;
        let broken = peer & READ_CLOSED != 0;
        let Ok(available) = self.incoming().available() else { return ERR; };
        let Ok(room) = self.outgoing().room() else { return ERR; };
        let mut events = 0;
        if available != 0 || eof || read_closed { events |= IN; }
        if eof { events |= RDHUP; }
        if !write_closed && !broken && room != 0 { events |= OUT; }
        // Final close already wakes both sides through HUP. Reporting ERR
        // as well makes clients discard a valid response before reading it.
        if broken && !write_closed && peer & RELEASED == 0 { events |= ERR; }
        if (eof || read_closed) && (write_closed || broken) { events |= HUP; }
        events
    }

    pub fn write(&self, bytes: &[u8]) -> Result<usize, StreamError> {
        if bytes.is_empty() { return Ok(0); }
        if self.own.stream_flags.load(Relaxed) & WRITE_CLOSED != 0 || self.peer_flags() & READ_CLOSED != 0 {
            return Err(StreamError::BrokenPipe);
        }
        let n = self.outgoing().write_checked(bytes, || !self.revoked())
            .map_err(|_| StreamError::InvalidCursor)?.ok_or(StreamError::BrokenPipe)?;
        if n == 0 { Err(StreamError::WouldBlock) } else { Ok(n) }
    }

    pub fn read(&self, out: &mut [u8], peek: bool) -> Result<usize, StreamError> {
        if self.revoked() || out.is_empty() || self.own.stream_flags.load(Relaxed) & READ_CLOSED != 0 { return Ok(0); }
        // Observing shutdown must also make the final publication visible.
        let closed = self.peer_flags() & WRITE_CLOSED != 0;
        let Some(n) = self.incoming().read_checked(out, peek, || !self.revoked())
            .map_err(|_| StreamError::InvalidCursor)? else { return Ok(0) };
        if n == 0 && !closed { Err(StreamError::WouldBlock) } else { Ok(n) }
    }

    pub fn shutdown_write(&self) { self.own.stream_flags.fetch_or(WRITE_CLOSED, Release); }
    pub fn shutdown_read(&self) { self.own.stream_flags.fetch_or(READ_CLOSED, Release); }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn primary_stream_accepts_crossed_bursts_with_all_lanes_configured() {
        let (a, b) = (Page::empty(), Page::empty());
        let client = Stream::new(&a, &b);
        let server = Stream::new(&b, &a);
        server.set_listening(true);
        client.connect().unwrap();
        assert!(server.accept());
        // Both peers can send a second small record before either starts reading.
        for _ in 0..2 {
            assert_eq!(client.write(&[1; 128]), Ok(128));
            assert_eq!(server.write(&[2; 128]), Ok(128));
        }
        for (receiver, byte) in [(client, 2), (server, 1)] {
            let mut data = [0; 256];
            assert_eq!(receiver.read(&mut data, false), Ok(data.len()));
            assert_eq!(data, [byte; 256]);
        }
    }

    #[test]
    fn every_connection_can_exchange_a_burst_before_either_side_reads() {
        let (a, b) = (Page::empty(), Page::empty());
        for lane in Lane::all() {
            let byte = lane.index() as u8 + 1;
            let client = Stream::on(&a, &b, lane);
            let server = Stream::on(&b, &a, lane);
            server.set_listening(true);
            client.connect().unwrap();
            assert!(server.accept());
            assert_eq!(client.write(&[byte; EXTRA_CAPACITY]), Ok(EXTRA_CAPACITY));
            assert_eq!(server.write(&[!byte; EXTRA_CAPACITY]), Ok(EXTRA_CAPACITY));
        }
        for lane in Lane::all() {
            let byte = lane.index() as u8 + 1;
            let mut buf = [0; EXTRA_CAPACITY];
            assert_eq!(Stream::on(&b, &a, lane).read(&mut buf, false), Ok(EXTRA_CAPACITY));
            assert_eq!(buf, [byte; EXTRA_CAPACITY]);
            assert_eq!(Stream::on(&a, &b, lane).read(&mut buf, false), Ok(EXTRA_CAPACITY));
            assert_eq!(buf, [!byte; EXTRA_CAPACITY]);
        }
    }

    #[test]
    fn two_connections_share_only_the_service_lifetime() {
        let (a, b) = (Page::empty(), Page::empty());
        let (client, server) = (Stream::new(&a, &b), Stream::new(&b, &a));
        let (other, accepted) = (Stream::on(&a, &b, Lane::all()[1]), Stream::on(&b, &a, Lane::all()[1]));
        let control = super::super::region::Control::pair();
        let client = client.with_control(&control);
        let other = other.with_control(&control);
        server.set_listening(true);
        accepted.set_listening(true);
        client.connect().unwrap();
        other.connect().unwrap();
        assert!(server.accept() && accepted.accept());
        assert_eq!(other.write(&[7; EXTRA_CAPACITY + 1]), Ok(EXTRA_CAPACITY));
        assert_eq!(other.write(b"x"), Err(StreamError::WouldBlock));
        assert_eq!(server.read(&mut [0], false), Err(StreamError::WouldBlock));
        assert_eq!(client.write(b"A"), Ok(1));
        other.release();
        accepted.release();
        accepted.rearm();
        other.connect().unwrap();
        assert!(accepted.accept());
        assert_eq!(accepted.read(&mut [0], false), Err(StreamError::WouldBlock));
        assert_eq!(accepted.write(b"B"), Ok(1));
        let mut byte = [0];
        assert_eq!(server.read(&mut byte, false), Ok(1));
        assert_eq!(byte, *b"A");
        assert_eq!(other.read(&mut byte, false), Ok(1));
        assert_eq!(byte, *b"B");
        b.writer_closed.store(1, Release);
        assert_eq!(client.read(&mut byte, false), Err(StreamError::WouldBlock));
        assert_eq!(server.write(b"discard"), Ok(7));
        control.depart(1);
        assert_eq!(client.write(b"x"), Err(StreamError::BrokenPipe));
        assert_eq!(other.readiness() & 0x15, 0x11);
        assert_eq!(client.read(&mut byte, false), Ok(0));
        assert_eq!(other.read(&mut byte, false), Ok(0));
    }

    #[test]
    fn partial_io_wraparound_peek_and_half_close() {
        let (first, second) = (Page::empty(), Page::empty());
        let a = Stream::new(&first, &second);
        let b = Stream::new(&second, &first);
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
                let tx = Stream::new(&first, &second);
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
            let rx = Stream::new(&second, &first);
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
        let client = Stream::new(&first, &second);
        let server = Stream::new(&second, &first);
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
    fn reconnect_discards_unread_bytes_only_after_both_last_closes() {
        let (first, second) = (Page::empty(), Page::empty());
        let client = Stream::new(&first, &second);
        let server = Stream::new(&second, &first);
        server.set_listening(true);
        for round in 0..8 {
            client.connect().unwrap();
            assert_eq!(client.write(&[round; CAPACITY]), Ok(CAPACITY));
            assert!(server.accept());
            assert_eq!(server.write(&[round; CAPACITY]), Ok(CAPACITY));
            let mut byte = [0];
            assert_eq!(client.read(&mut byte, false), Ok(1));
            assert_eq!(byte, [round]);
            assert_eq!(server.read(&mut byte, false), Ok(1));
            assert_eq!(byte, [round]);
            client.release();
            server.shutdown_read();
            server.shutdown_write();
            server.rearm();
            assert_eq!(client.connect(), Err(ConnectError::Closing));
            server.release();
            server.rearm();
            assert!(!server.accept_pending());
        }
    }

    #[test]
    fn reverse_connect_cannot_replace_an_accepted_stream() {
        let (first, second) = (Page::empty(), Page::empty());
        let client = Stream::new(&first, &second);
        let server = Stream::new(&second, &first);
        client.set_listening(true);
        server.set_listening(true);
        client.connect().unwrap();
        client.write(b"q").unwrap();
        assert!(server.accept());
        assert_eq!(server.connect(), Err(ConnectError::AlreadyConnected));
        assert_eq!(server.read(&mut [0], false), Ok(1));
        server.release();
        server.rearm();
        assert_eq!(client.read(&mut [0], false), Ok(0));
        client.release();
        server.rearm();
        client.connect().unwrap();
        client.write(b"r").unwrap();
        client.release();
        assert!(server.accept());
        let mut byte = [0];
        assert_eq!(server.read(&mut byte, false), Ok(1));
        assert_eq!(&byte, b"r");
        assert_eq!(server.read(&mut byte, false), Ok(0));
    }

    #[test]
    fn readiness_tracks_credit_data_and_independent_shutdown() {
        let (first, second) = (Page::empty(), Page::empty());
        let a = Stream::new(&first, &second);
        let b = Stream::new(&second, &first);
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
    fn final_close_reports_eof_without_a_spurious_socket_error() {
        let (first, second) = (Page::empty(), Page::empty());
        let server = Stream::new(&first, &second);
        let client = Stream::new(&second, &first);
        assert_eq!(server.write(b"ok"), Ok(2));
        server.release();
        let mut buf = [0; 2];
        assert_eq!(client.readiness(), 1 | 16 | 0x2000);
        assert_eq!(client.read(&mut buf, false), Ok(2));
        assert_eq!(&buf, b"ok");
        assert_eq!(client.readiness(), 1 | 16 | 0x2000);
        assert_eq!(client.read(&mut buf, false), Ok(0));
        assert_eq!(client.write(b"x"), Err(StreamError::BrokenPipe));
    }

    #[test]
    fn rejects_out_of_range_peer_cursors() {
        let (own, peer) = (Page::empty(), Page::empty());
        let stream = Stream::new(&own, &peer);
        peer.published.store(CAPACITY as u32 + 1, Relaxed);
        peer.acknowledged.store(1, Relaxed);
        assert_eq!(stream.read(&mut [0], false), Err(StreamError::InvalidCursor));
        assert_eq!(stream.write(b"x"), Err(StreamError::InvalidCursor));
    }
}
