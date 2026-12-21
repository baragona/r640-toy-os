// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Local stream sockets over per-connection single-writer pages: connection
// flags, connect/accept/close state machine and byte read/write on connections.
use super::byte_ring::{RingReader, RingTransfer, RingWriter};
use core::sync::atomic::{AtomicU8, AtomicU32};
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};

// A connection never shares a writable page with another connection.
// Each side publishes its own bytes and acknowledges the reverse ring.
use super::EXTRA_STREAM_CONNECTIONS as EXTRA_CONNECTIONS;
const CAPACITY: usize = 2048;
const LISTENING: u8 = 1;
const CONNECTING: u8 = 2;
const READ_CLOSED: u8 = 4;
const WRITE_CLOSED: u8 = 8;
const ACCEPTED: u8 = 16;
const RELEASED: u8 = 32;
const GENERATION: u8 = 64;

#[derive(Debug, PartialEq)]
pub enum StreamError { WouldBlock, BrokenPipe, InvalidRingPosition }

#[derive(Debug, PartialEq)]
pub enum ConnectError { Refused, AlreadyConnected, Closing }

#[repr(C, align(4096))]
pub struct StreamPage {
    published: AtomicU32,
    acknowledged: AtomicU32,
    payload: [AtomicU8; CAPACITY],
    reserved: [AtomicU8; 4096 - CAPACITY - 8],
}
const _: () = assert!(size_of::<StreamPage>() == 4096 && CAPACITY.is_power_of_two());

impl StreamPage {
    pub const fn empty() -> Self {
        Self {
            published: AtomicU32::new(0), acknowledged: AtomicU32::new(0),
            payload: [const { AtomicU8::new(0) }; CAPACITY],
            reserved: [const { AtomicU8::new(0) }; 4096 - CAPACITY - 8],
        }
    }
}

// Only services negotiate reuse. Keep their control words off the
// individually mappable pages containing data and connection positions.
#[repr(C, align(4096))]
pub struct StreamFlags([AtomicU8; 4096]);

#[repr(C)]
pub struct StreamEndpoints {
    pub data: [StreamPage; StreamId::COUNT],
    pub flags: StreamFlags,
}
impl StreamEndpoints {
    pub const PAGES: usize = super::STREAM_ENDPOINT_PAGES;
    /// Both services have lost their mappings. Clear even the unused bytes
    /// of guest-writable pages before handing them to a different pair.
    #[cfg(not(target_os = "none"))]
    pub fn reset_retired(&self) {
        for page in &self.data {
            page.published.store(0, Relaxed);
            page.acknowledged.store(0, Relaxed);
            for byte in page.payload.iter().chain(&page.reserved) { byte.store(0, Relaxed); }
        }
        for byte in &self.flags.0 { byte.store(0, Relaxed); }
    }

    #[expect(clippy::declare_interior_mutable_const, reason = "each static grant needs its own atomic storage")]
    pub const EMPTY: Self = {
        Self {
            data: [const { StreamPage::empty() }; StreamId::COUNT],
            flags: StreamFlags([const { AtomicU8::new(0) }; 4096]),
        }
    };
}
const _: () = assert!(StreamId::COUNT <= 4096);
const _: () = assert!(size_of::<StreamEndpoints>() == StreamEndpoints::PAGES * 4096);

#[derive(Clone, Copy, PartialEq)]
pub struct StreamId(usize);
impl StreamId {
    pub const COUNT: usize = 1 + EXTRA_CONNECTIONS;
    pub fn all() -> [Self; Self::COUNT] { core::array::from_fn(Self) }
    pub fn index(self) -> usize { self.0 }
}

// A readiness bit can be identical before and after a drain/refill.
// Track the peer's actual publications and returned credit instead. A
// single bounded ring cannot wrap a position between service sweeps without
// the local endpoint also moving. This snapshot is only a wakeup hint.
#[derive(Clone, Copy, PartialEq)]
pub struct StreamProgress {
    published: u32,
    acknowledged: u32,
    local: u8,
    remote: u8,
}

/// A single duplex connection. No listener flags, sibling connections or authority
/// to reconnect. Only one actor per endpoint may advance its positions.
pub struct StreamData<'a> {
    own: &'a StreamPage,
    peer: &'a StreamPage,
    control: Option<(&'a super::shared_region::RegionControl, u32)>,
}

impl<'a> StreamData<'a> {
    pub fn granted(own: &'a StreamPage, peer: &'a StreamPage, control: &'a super::shared_region::RegionControl) -> Self {
        Self { own, peer, control: Some((control, control.snapshot().generation)) }
    }

    fn revoked(&self) -> bool { self.control.is_some_and(|(page, generation)| page.pair_generation() != Some(generation)) }

    fn outgoing(&self) -> RingWriter<'_, 1> {
        RingWriter { bytes: &self.own.payload, published: &self.own.published, readers: [&self.peer.acknowledged] }
    }

    fn incoming(&self) -> RingReader<'_> {
        RingReader { bytes: &self.peer.payload, published: &self.peer.published, acknowledged: &self.own.acknowledged }
    }

    pub fn write(&self, bytes: &[u8]) -> Result<usize, StreamError> {
        self.write_progress(bytes).map(|write| write.bytes)
    }

    pub fn write_progress(&self, bytes: &[u8]) -> Result<RingTransfer, StreamError> {
        if bytes.is_empty() { return Ok(RingTransfer::default()); }
        if self.revoked() { return Err(StreamError::BrokenPipe); }
        let write = self.outgoing().write_progress(bytes, || !self.revoked())
            .map_err(|_| StreamError::InvalidRingPosition)?.ok_or(StreamError::BrokenPipe)?;
        if write.bytes == 0 { Err(StreamError::WouldBlock) } else { Ok(write) }
    }

    pub fn read(&self, out: &mut [u8], peek: bool, closed: bool) -> Result<usize, StreamError> {
        self.read_progress(out, peek, closed).map(|read| read.bytes)
    }

    fn read_progress(&self, out: &mut [u8], peek: bool, closed: bool) -> Result<RingTransfer, StreamError> {
        if out.is_empty() { return Ok(RingTransfer::default()); }
        if self.revoked() { return Ok(RingTransfer::default()); }
        let Some(read) = self.incoming().read_progress(out, peek, || !self.revoked())
            .map_err(|_| StreamError::InvalidRingPosition)? else { return Ok(RingTransfer::default()) };
        if read.bytes == 0 && !closed { Err(StreamError::WouldBlock) } else { Ok(read) }
    }
}

pub struct LocalStream<'a> {
    data: StreamData<'a>,
    local_state: &'a AtomicU8,
    remote_state: &'a AtomicU8,
}
impl<'a> LocalStream<'a> {
    #[cfg(test)]
    pub fn new(own: &'a StreamEndpoints, peer: &'a StreamEndpoints) -> Self {
        Self::on(own, peer, StreamId(0))
    }
    pub fn on(own: &'a StreamEndpoints, peer: &'a StreamEndpoints, stream_id: StreamId) -> Self {
        let i = stream_id.index();
        Self {
            data: StreamData { own: &own.data[i], peer: &peer.data[i], control: None },
            local_state: &own.flags.0[i], remote_state: &peer.flags.0[i],
        }
    }

    pub fn with_control(mut self, control: &'a super::shared_region::RegionControl) -> Self {
        self.data = StreamData::granted(self.data.own, self.data.peer, control);
        self
    }

    pub fn revoked(&self) -> bool { self.data.revoked() }

    pub fn progress(&self) -> Option<StreamProgress> {
        if self.revoked() { return None; }
        Some(StreamProgress {
            published: self.data.peer.published.load(Acquire),
            acknowledged: self.data.peer.acknowledged.load(Acquire),
            local: self.local_state.load(Relaxed),
            remote: self.remote_state.load(Acquire),
        })
    }

    pub fn set_listening(&self, listening: bool) {
        if self.revoked() { return; }
        if listening { self.local_state.fetch_or(LISTENING, Release); }
        else { self.local_state.fetch_and(!LISTENING, Release); }
    }

    // Only the final descriptor close releases an endpoint. A half-close or
    // shutdown(SHUT_RDWR) still leaves the application holding its descriptor.
    pub fn release(&self) {
        if self.revoked() { return; }
        self.local_state.fetch_or(READ_CLOSED | WRITE_CLOSED | RELEASED, Release);
    }

    // A released endpoint still owes the peer a generation handshake.
    // Only an unbound endpoint can sleep solely on its next local RPC.
    pub fn needs_peer_progress(&self) -> bool {
        !self.revoked() && self.local_state.load(Relaxed) & !GENERATION != 0
    }

    // Only the accepting endpoint advances the generation after both releases.
    // The former dialer echoes it even when idle so either listener can dial
    // next. Drain each side's unread input before advertising it as reusable.
    pub fn rearm(&self) {
        let own = self.local_state.load(Relaxed);
        if own & RELEASED == 0 || self.revoked() { return; }
        let peer = self.remote_state.load(Acquire);
        let advanced = (own ^ peer) & GENERATION != 0;
        if own & ACCEPTED != 0 && peer & RELEASED != 0 && !advanced {
            self.restart((own & (LISTENING | GENERATION)) ^ GENERATION);
        } else if own & CONNECTING != 0 && advanced {
            self.restart((own & LISTENING) | (peer & GENERATION));
        }
    }

    fn restart(&self, flags: u8) {
        self.data.own.acknowledged.store(self.data.peer.published.load(Acquire), Relaxed);
        self.local_state.store(flags, Release);
    }

    pub fn connect(&self) -> Result<(), ConnectError> {
        let own = self.local_state.load(Relaxed);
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
        let own = self.local_state.load(Relaxed);
        let peer = self.peer_flags();
        own & (LISTENING | ACCEPTED | CONNECTING) == LISTENING && peer & CONNECTING != 0
            && (own ^ peer) & GENERATION == 0
    }

    pub fn accept(&self) -> bool {
        self.accept_pending() && self.local_state.fetch_or(ACCEPTED, Release) & ACCEPTED == 0
    }

    fn peer_flags(&self) -> u8 {
        if self.revoked() { READ_CLOSED | WRITE_CLOSED }
        else { self.remote_state.load(Acquire) }
    }

    pub(super) fn unread_bytes(&self, buffered: usize) -> Option<usize> {
        if self.revoked() || self.local_state.load(Relaxed) & READ_CLOSED != 0 {
            return Some(0);
        }
        buffered.checked_add(self.data.incoming().available().ok()?)
    }

    pub(super) fn incoming_full(&self) -> bool {
        self.data.incoming().available() == Ok(self.data.peer.payload.len())
    }

    /// Linux poll/epoll event bits for a connected stream. A peer's
    /// half-close wakes readers even after the final bytes have been drained.
    pub fn readiness(&self) -> u32 { self.readiness_with_position().0 }

    pub(super) fn readiness_with_position(&self) -> (u32, u32) {
        const IN: u32 = 1;
        const OUT: u32 = 4;
        const ERR: u32 = 8;
        const HUP: u32 = 16;
        const RDHUP: u32 = 0x2000;
        if self.revoked() { return (IN | ERR | HUP | RDHUP, 0); }
        let peer = self.peer_flags();
        let eof = peer & WRITE_CLOSED != 0;
        let read_closed = self.local_state.load(Relaxed) & READ_CLOSED != 0;
        let write_closed = self.local_state.load(Relaxed) & WRITE_CLOSED != 0;
        let broken = peer & READ_CLOSED != 0;
        let Ok((available, published)) = self.data.incoming().available_with_position() else { return (ERR, 0); };
        let Ok(room) = self.data.outgoing().room() else { return (ERR, 0); };
        let mut events = 0;
        if available != 0 || eof || read_closed { events |= IN; }
        if eof { events |= RDHUP; }
        if !write_closed && !broken && room != 0 { events |= OUT; }
        // Final close already wakes both sides through HUP. Reporting ERR
        // as well makes clients discard a valid response before reading it.
        if broken && !write_closed && peer & RELEASED == 0 { events |= ERR; }
        if (eof || read_closed) && (write_closed || broken) { events |= HUP; }
        (events, published)
    }

    pub fn write(&self, bytes: &[u8]) -> Result<usize, StreamError> {
        self.write_progress(bytes).map(|write| write.bytes)
    }

    pub fn write_progress(&self, bytes: &[u8]) -> Result<RingTransfer, StreamError> {
        if bytes.is_empty() { return Ok(RingTransfer::default()); }
        if self.local_state.load(Relaxed) & WRITE_CLOSED != 0 || self.peer_flags() & READ_CLOSED != 0 {
            return Err(StreamError::BrokenPipe);
        }
        self.data.write_progress(bytes)
    }

    pub fn read(&self, out: &mut [u8], peek: bool) -> Result<usize, StreamError> {
        self.read_progress(out, peek).map(|read| read.bytes)
    }

    pub(super) fn read_progress(&self, out: &mut [u8], peek: bool) -> Result<RingTransfer, StreamError> {
        if self.revoked() || out.is_empty() || self.local_state.load(Relaxed) & READ_CLOSED != 0 {
            return Ok(RingTransfer::default());
        }
        // Observing shutdown must also make the final publication visible.
        let closed = self.peer_flags() & WRITE_CLOSED != 0;
        self.data.read_progress(out, peek, closed)
    }

    pub fn shutdown_write(&self) { if self.revoked() { return; } self.local_state.fetch_or(WRITE_CLOSED, Release); }
    pub fn shutdown_read(&self) { if self.revoked() { return; } self.local_state.fetch_or(READ_CLOSED, Release); }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn data_pages_alone_carry_a_duplex_stream_until_revocation() {
        let (a, b) = (StreamPage::empty(), StreamPage::empty());
        let control = super::super::shared_region::RegionControl::pair();
        let left = StreamData::granted(&a, &b, &control);
        let right = StreamData::granted(&b, &a, &control);
        assert_eq!(left.write(b"abc"), Ok(3));
        assert_eq!(right.write(b"x"), Ok(1));
        let mut buf = [0; 3];
        assert_eq!(right.read(&mut buf, true, false), Ok(3));
        assert_eq!(&buf, b"abc");
        assert_eq!(right.read(&mut buf, false, true), Ok(3));
        assert_eq!(right.read(&mut buf, false, true), Ok(0));
        control.depart(0);
        assert_eq!(left.read(&mut buf, false, false), Ok(0));
        assert_eq!(right.write(b"y"), Err(StreamError::BrokenPipe));
    }

    #[test]
    fn application_stream_accepts_crossed_bursts_with_all_connections_configured() {
        let (a, b) = (StreamEndpoints::EMPTY, StreamEndpoints::EMPTY);
        let client = LocalStream::new(&a, &b);
        let server = LocalStream::new(&b, &a);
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
        let (a, b) = (StreamEndpoints::EMPTY, StreamEndpoints::EMPTY);
        for stream_id in StreamId::all() {
            let byte = stream_id.index() as u8 + 1;
            let client = LocalStream::on(&a, &b, stream_id);
            let server = LocalStream::on(&b, &a, stream_id);
            server.set_listening(true);
            client.connect().unwrap();
            assert!(server.accept());
            assert_eq!(client.write(&[byte; CAPACITY]), Ok(CAPACITY));
            assert_eq!(server.write(&[!byte; CAPACITY]), Ok(CAPACITY));
        }
        for stream_id in StreamId::all() {
            let byte = stream_id.index() as u8 + 1;
            let mut buf = [0; CAPACITY];
            assert_eq!(LocalStream::on(&b, &a, stream_id).read(&mut buf, false), Ok(CAPACITY));
            assert_eq!(buf, [byte; CAPACITY]);
            assert_eq!(LocalStream::on(&a, &b, stream_id).read(&mut buf, false), Ok(CAPACITY));
            assert_eq!(buf, [!byte; CAPACITY]);
        }
    }

    #[test]
    fn two_connections_share_only_the_service_lifetime() {
        let (a, b) = (StreamEndpoints::EMPTY, StreamEndpoints::EMPTY);
        let (client, server) = (LocalStream::new(&a, &b), LocalStream::new(&b, &a));
        let (other, accepted) = (LocalStream::on(&a, &b, StreamId::all()[1]), LocalStream::on(&b, &a, StreamId::all()[1]));
        let control = super::super::shared_region::RegionControl::pair();
        let client = client.with_control(&control);
        let other = other.with_control(&control);
        server.set_listening(true);
        accepted.set_listening(true);
        client.connect().unwrap();
        other.connect().unwrap();
        assert!(server.accept() && accepted.accept());
        assert_eq!(other.write(&[7; CAPACITY + 1]), Ok(CAPACITY));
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
        b.flags.0[1].fetch_or(WRITE_CLOSED, Release);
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
        let (first, second) = (StreamEndpoints::EMPTY, StreamEndpoints::EMPTY);
        let a = LocalStream::new(&first, &second);
        let b = LocalStream::new(&second, &first);
        first.data[0].published.store(u32::MAX - 1, Relaxed);
        second.data[0].acknowledged.store(u32::MAX - 1, Relaxed);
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
        let (first, second) = (StreamEndpoints::EMPTY, StreamEndpoints::EMPTY);
        let input: Vec<_> = (0..65_537usize).map(|i| (i % 251) as u8).collect();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let tx = LocalStream::new(&first, &second);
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
            let rx = LocalStream::new(&second, &first);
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
        let (first, second) = (StreamEndpoints::EMPTY, StreamEndpoints::EMPTY);
        let client = LocalStream::new(&first, &second);
        let server = LocalStream::new(&second, &first);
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
        let (first, second) = (StreamEndpoints::EMPTY, StreamEndpoints::EMPTY);
        let client = LocalStream::new(&first, &second);
        let server = LocalStream::new(&second, &first);
        server.set_listening(true);
        assert!(server.needs_peer_progress());
        assert!(!client.needs_peer_progress());
        for round in 0..8 {
            client.connect().unwrap();
            assert!(client.needs_peer_progress());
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
            assert!(client.needs_peer_progress());
            server.rearm();
            assert!(!server.accept_pending());
        }
    }

    #[test]
    fn either_listener_can_dial_after_both_descriptors_close() {
        let (a, b) = (StreamEndpoints::EMPTY, StreamEndpoints::EMPTY);
        let left = LocalStream::new(&a, &b);
        let right = LocalStream::new(&b, &a);
        left.set_listening(true);
        right.set_listening(true);
        for round in 0..8 {
            let (dialer, listener) = if round % 2 == 0 { (&left, &right) } else { (&right, &left) };
            dialer.connect().unwrap();
            assert!(listener.accept());
            for side in [dialer, listener] {
                assert_eq!(side.read(&mut [0], false), Err(StreamError::WouldBlock));
            }
            for side in [dialer, listener] {
                assert_eq!(side.write(&[round; CAPACITY]), Ok(CAPACITY));
            }
            for side in [dialer, listener] {
                side.release();
            }
            dialer.rearm();
            listener.rearm();
            dialer.rearm();
            assert!(!left.accept_pending() && !right.accept_pending());
        }
    }

    #[test]
    fn reverse_connect_cannot_replace_an_accepted_stream() {
        let (first, second) = (StreamEndpoints::EMPTY, StreamEndpoints::EMPTY);
        let client = LocalStream::new(&first, &second);
        let server = LocalStream::new(&second, &first);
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
        let (first, second) = (StreamEndpoints::EMPTY, StreamEndpoints::EMPTY);
        let a = LocalStream::new(&first, &second);
        let b = LocalStream::new(&second, &first);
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
        second.data[0].acknowledged.store(123456, Relaxed);
        assert_eq!(a.readiness(), 8);
    }

    #[test]
    fn final_close_reports_eof_without_a_spurious_socket_error() {
        let (first, second) = (StreamEndpoints::EMPTY, StreamEndpoints::EMPTY);
        let server = LocalStream::new(&first, &second);
        let client = LocalStream::new(&second, &first);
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
    fn rejects_out_of_range_peer_positions() {
        let (own, peer) = (StreamEndpoints::EMPTY, StreamEndpoints::EMPTY);
        let stream = LocalStream::new(&own, &peer);
        peer.data[0].published.store(CAPACITY as u32 + 1, Relaxed);
        peer.data[0].acknowledged.store(1, Relaxed);
        assert_eq!(stream.read(&mut [0], false), Err(StreamError::InvalidRingPosition));
        assert_eq!(stream.write(b"x"), Err(StreamError::InvalidRingPosition));
    }
}
