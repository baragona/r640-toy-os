// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
//! Owned byte storage and borrowed views over single-writer pages. The grant fixes the participants.
#[cfg(loom)]
use loom::sync::atomic::{fence, AtomicU8, AtomicU32, Ordering::{Acquire, Relaxed, Release}};
#[cfg(not(loom))]
use core::sync::atomic::{fence, AtomicU8, AtomicU32, Ordering::{Acquire, Relaxed, Release}};

#[derive(Debug, PartialEq)]
pub struct InvalidRingPosition;

/// Whether this operation consumed all observed bytes (read) or space (write).
/// A peek never consumes bytes. Peers can change readiness immediately.
#[derive(Debug, Default, PartialEq)]
pub struct RingTransfer {
    pub bytes: usize,
    pub exhausted: bool,
}

// The position is the event word. Keep the writer separate from peer observers.
#[derive(Clone, Copy)]
struct RingEvent<'a>(&'a AtomicU32);
impl RingEvent<'_> {
    fn observe(self) -> u32 { self.0.load(Acquire) }
    fn publish(self, value: u32) { self.0.store(value, Release); }
}

/// A single-reader ring owned by one protection domain. Cross-domain
/// grants place the writer and reader words on separate pages instead.
#[cfg(not(loom))]
pub struct ByteRing<const BYTES: usize> {
    bytes: [AtomicU8; BYTES],
    published: AtomicU32,
    acknowledged: AtomicU32,
}
#[cfg(not(loom))]
impl<const BYTES: usize> ByteRing<BYTES> {
    pub const EMPTY: Self = Self {
        bytes: [const { AtomicU8::new(0) }; BYTES],
        published: AtomicU32::new(0), acknowledged: AtomicU32::new(0),
    };
    pub fn discard(&self) { self.acknowledged.store(self.published.load(Acquire), Release); }
    pub fn reader(&self) -> RingReader<'_> {
        RingReader { bytes: &self.bytes, published: &self.published, acknowledged: &self.acknowledged }
    }
    pub fn writer(&self) -> RingWriter<'_, 1> {
        RingWriter { bytes: &self.bytes, published: &self.published, readers: [&self.acknowledged] }
    }

}

pub struct RingWriter<'a, const N: usize> {
    pub bytes: &'a [AtomicU8],
    pub published: &'a AtomicU32,
    pub readers: [&'a AtomicU32; N],
}

pub struct RingReader<'a> {
    pub bytes: &'a [AtomicU8],
    pub published: &'a AtomicU32,
    pub acknowledged: &'a AtomicU32,
}

fn distance(published: u32, acknowledged: u32, capacity: usize) -> Result<usize, InvalidRingPosition> {
    if capacity == 0 || capacity >= 1 << 31 { return Err(InvalidRingPosition); }
    let used = if capacity.is_power_of_two() {
        published.wrapping_sub(acknowledged) as usize
    } else {
        // Pipe sizes follow the syscall payload. Wrap on two complete laps
        // so the byte index stays continuous even when capacity doesn't divide 2^32.
        let limit = 2 * capacity as u64;
        if published as u64 >= limit || acknowledged as u64 >= limit { return Err(InvalidRingPosition); }
        ((published as u64 + limit - acknowledged as u64) % limit) as usize
    };
    if used > capacity { return Err(InvalidRingPosition); }
    Ok(used)
}

fn advance(pos: u32, n: usize, capacity: usize) -> u32 {
    if capacity.is_power_of_two() { pos.wrapping_add(n as u32) }
    else { ((pos as u64 + n as u64) % (2 * capacity as u64)) as u32 }
}

// distance has validated a nonempty ring and bounded the transfer to one
// lap. Keep the wrap branch outside the per-byte atomic copy loops.
fn ring_segments(bytes: &[AtomicU8], position: u32, n: usize) -> [&[AtomicU8]; 2] {
    let (prefix, suffix) = bytes.split_at(position as usize % bytes.len());
    let first = n.min(suffix.len());
    [&suffix[..first], &prefix[..n - first]]
}

impl<const N: usize> RingWriter<'_, N> {
    fn space(&self, published: u32, capacity: usize) -> Result<usize, InvalidRingPosition> {
        if N == 0 { return Err(InvalidRingPosition); }
        let mut room = capacity;
        for acknowledged in self.readers {
            let used = distance(published, RingEvent(acknowledged).observe(), capacity)?;
            room = room.min(capacity - used);
        }
        Ok(room)
    }

    pub fn room(&self) -> Result<usize, InvalidRingPosition> {
        self.space(self.published.load(Relaxed), self.bytes.len())
    }

    pub fn write(&self, src: &[u8]) -> Result<usize, InvalidRingPosition> {
        self.write_checked(src, || true).map(Option::unwrap_or_default)
    }

    pub fn write_all(&self, src: &[u8]) -> Result<bool, InvalidRingPosition> {
        Ok(self.push(src, true, || true)?.is_some_and(|w| w.bytes == src.len()))
    }

    // Like read_checked, the caller pins the backing for this operation.
    // Closure during staging leaves the bytes outside the published range.
    pub fn write_checked(&self, src: &[u8], live: impl Fn() -> bool)
        -> Result<Option<usize>, InvalidRingPosition>
    {
        Ok(self.write_progress(src, live)?.map(|write| write.bytes))
    }

    pub(crate) fn write_progress(&self, src: &[u8], live: impl Fn() -> bool)
        -> Result<Option<RingTransfer>, InvalidRingPosition>
    {
        self.push(src, false, live)
    }

    fn push(&self, src: &[u8], whole: bool, live: impl Fn() -> bool)
        -> Result<Option<RingTransfer>, InvalidRingPosition>
    {
        if !live() { return Ok(None); }
        let published = self.published.load(Relaxed);
        // Preserve this snapshot for edge-triggered writers. A concurrent
        // reader can return credit before the caller observes readiness.
        let room = self.space(published, self.bytes.len())?;
        let n = if whole && room < src.len() { 0 } else { src.len().min(room) };
        // A detached reader can still be copying the previous lap. If it
        // sees any replacement byte it must also observe the departure,
        // even before this writer publishes the new position.
        if n != 0 { fence(Release); }
        let [tail, wrap] = ring_segments(self.bytes, published, n);
        let (first, rest) = src[..n].split_at(tail.len());
        for (cells, data) in [(tail, first), (wrap, rest)] {
            for (cell, &byte) in cells.iter().zip(data) {
                cell.store(byte, Relaxed);
            }
        }
        if !live() { return Ok(None); }
        if n > 0 { RingEvent(self.published).publish(advance(published, n, self.bytes.len())); }
        Ok(Some(RingTransfer { bytes: n, exhausted: n == room }))
    }
}

// A endpoint counts complete frames instead of bytes. A frame occupies
// the entire slot until acknowledged, even for a short payload.
impl RingWriter<'_, 1> {
    pub fn write_frame(&self, src: &[u8], length: &AtomicU32, prepare: impl FnOnce()) -> bool {
        let published = self.published.load(Relaxed);
        if src.len() > self.bytes.len() || self.space(published, 1) != Ok(1) { return false; }
        for (cell, &byte) in self.bytes.iter().zip(src) { cell.store(byte, Relaxed); }
        prepare();
        length.store(src.len() as u32, Relaxed);
        RingEvent(self.published).publish(advance(published, 1, 1));
        true
    }
}

impl RingReader<'_> {
    pub fn frame_pending(&self) -> bool {
        RingEvent(self.published).observe() != self.acknowledged.load(Relaxed)
    }

    // Consume invalid frames once so a bad peer cannot wedge the next
    // exchange. Never reread a peer-controlled counter or length.
    pub fn read_frame(&self, dst: &mut [u8], length: &AtomicU32, permits: impl FnOnce(usize) -> bool)
        -> Result<Option<usize>, InvalidRingPosition>
    {
        self.consume_frame(dst, length, permits, <[u8]>::len)
    }

    /// Keep the producer's storage reserved until the consumer has finished
    /// with the snapshot, including references to any out-of-line payload.
    pub fn consume_frame<T>(&self, dst: &mut [u8], length: &AtomicU32,
        permits: impl FnOnce(usize) -> bool, consume: impl FnOnce(&[u8]) -> T,
    ) -> Result<Option<T>, InvalidRingPosition> {
        let acknowledged = self.acknowledged.load(Relaxed);
        let published = RingEvent(self.published).observe();
        if published == acknowledged { return Ok(None); }
        let n = length.load(Relaxed) as usize;
        let valid = distance(published, acknowledged, 1) == Ok(1)
            && n <= self.bytes.len() && n <= dst.len() && permits(n);
        let result = if valid {
            let frame = &mut dst[..n];
            for (out, cell) in frame.iter_mut().zip(self.bytes) { *out = cell.load(Relaxed); }
            Ok(Some(consume(frame)))
        } else { Err(InvalidRingPosition) };
        RingEvent(self.acknowledged).publish(published);
        result
    }

    fn pending(&self, acknowledged: u32) -> Result<usize, InvalidRingPosition> {
        distance(RingEvent(self.published).observe(), acknowledged, self.bytes.len())
    }

    pub fn available(&self) -> Result<usize, InvalidRingPosition> {
        self.available_with_position().map(|(bytes, _)| bytes)
    }

    // Readiness and the publication that triggered it must come from one load.
    pub(crate) fn available_with_position(&self) -> Result<(usize, u32), InvalidRingPosition> {
        let acknowledged = self.acknowledged.load(Relaxed);
        let published = RingEvent(self.published).observe();
        Ok((distance(published, acknowledged, self.bytes.len())?, published))
    }

    pub fn read(&self, dst: &mut [u8], peek: bool) -> Result<usize, InvalidRingPosition> {
        self.read_checked(dst, peek, || true).map(Option::unwrap_or_default)
    }

    pub fn read_checked(&self, dst: &mut [u8], peek: bool, live: impl Fn() -> bool)
        -> Result<Option<usize>, InvalidRingPosition>
    {
        Ok(self.read_progress(dst, peek, live)?.map(|transfer| transfer.bytes))
    }

    // Pages remain pinned for the copy. Check membership again before
    // acknowledging bytes so a discarded read cannot release any space.
    pub(crate) fn read_progress(&self, dst: &mut [u8], peek: bool, live: impl Fn() -> bool)
        -> Result<Option<RingTransfer>, InvalidRingPosition>
    {
        if !live() { return Ok(None); }
        let acknowledged = self.acknowledged.load(Relaxed);
        // An acquire load of a retired producer's published position can reveal a
        // departure that raced the first membership check.
        let pending = match self.pending(acknowledged) {
            Ok(pending) => pending,
            Err(_) if !live() => return Ok(None),
            Err(error) => return Err(error),
        };
        let n = dst.len().min(pending);
        let [tail, wrap] = ring_segments(self.bytes, acknowledged, n);
        let (first, rest) = dst[..n].split_at_mut(tail.len());
        for (cells, data) in [(tail, first), (wrap, rest)] {
            for (cell, byte) in cells.iter().zip(data) {
                *byte = cell.load(Relaxed);
            }
        }
        // Pair with the staging fence through any reused cell we read.
        if n != 0 { fence(Acquire); }
        if !live() { dst[..n].fill(0); return Ok(None); }
        if n > 0 && !peek { RingEvent(self.acknowledged).publish(advance(acknowledged, n, self.bytes.len())); }
        Ok(Some(RingTransfer { bytes: n, exhausted: !peek && n != 0 && n == pending }))
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn discard_preserves_the_writer_position_across_wrap() {
        let ring = ByteRing::<5>::EMPTY;
        assert_eq!(ring.writer().write_all(b"abcd"), Ok(true));
        ring.discard();
        assert_eq!(ring.reader().available(), Ok(0));
        assert_eq!(ring.writer().write_all(b"12345"), Ok(true));
        assert_eq!(ring.writer().write_all(b"!"), Ok(false));
        let mut out = [0; 5];
        assert_eq!(ring.reader().read(&mut out, false), Ok(5));
        assert_eq!(&out, b"12345");
    }

    #[test]
    fn wrapped_transfer_touches_only_the_requested_bytes() {
        let bytes = [const { AtomicU8::new(0) }; 5];
        let published = AtomicU32::new(9);
        let acknowledged = AtomicU32::new(9);
        let tx = RingWriter { bytes: &bytes, published: &published, readers: [&acknowledged] };
        let rx = RingReader { bytes: &bytes, published: &published, acknowledged: &acknowledged };
        assert_eq!(tx.write(b"abc"), Ok(3));
        assert_eq!(bytes.each_ref().map(|b| b.load(Relaxed)), *b"bc\0\0a");
        let mut dst = *b".....";
        assert_eq!(rx.read(&mut dst, true), Ok(3));
        assert_eq!(dst, *b"abc..");
        assert_eq!(acknowledged.load(Relaxed), 9);
        assert_eq!(rx.read(&mut dst[..2], false), Ok(2));
        assert_eq!(acknowledged.load(Relaxed), 1);
        assert_eq!(rx.available(), Ok(1));
    }

    #[test]
    fn racing_write_cannot_hide_a_drained_read() {
        let bytes = [AtomicU8::new(0), AtomicU8::new(0)];
        let published = AtomicU32::new(0);
        let acknowledged = AtomicU32::new(0);
        let tx = RingWriter { bytes: &bytes, published: &published, readers: [&acknowledged] };
        let rx = RingReader { bytes: &bytes, published: &published, acknowledged: &acknowledged };
        let mut dst = [0; 2];
        assert_eq!(tx.write(b"a"), Ok(1));
        let staged = core::cell::Cell::new(false);
        let result = rx.read_progress(&mut dst, false, || {
            if staged.replace(true) {
                assert_eq!(tx.write(b"b"), Ok(1));
            }
            true
        });
        assert_eq!(rx.available(), Ok(1));
        assert_eq!(dst[0], b'a');
        assert_eq!(result, Ok(Some(RingTransfer { bytes: 1, exhausted: true })));
        let peek = rx.read_progress(&mut dst, true, || true).unwrap().unwrap();
        assert_eq!(peek, RingTransfer { bytes: 1, exhausted: false });
        assert_eq!(dst[0], b'b');
        assert_eq!(rx.available(), Ok(1));
    }

    #[test]
    fn racing_read_cannot_hide_exhausted_write_credit() {
        let bytes = [AtomicU8::new(0), AtomicU8::new(0)];
        let published = AtomicU32::new(0);
        let acknowledged = AtomicU32::new(0);
        let tx = RingWriter { bytes: &bytes, published: &published, readers: [&acknowledged] };
        let rx = RingReader { bytes: &bytes, published: &published, acknowledged: &acknowledged };
        for payload in [b"b".as_slice(), b"bc"] {
            assert_eq!(tx.write(b"a"), Ok(1));
            let staged = core::cell::Cell::new(false);
            let result = tx.write_progress(payload, || {
                if staged.replace(true) {
                    // The reader consumes the old byte after the writer chose
                    // its count and before publication of the replacement.
                    assert_eq!(rx.read(&mut [0], false), Ok(1));
                }
                true
            });
            assert_eq!(tx.room(), Ok(1));
            assert_eq!(result, Ok(Some(RingTransfer { bytes: 1, exhausted: true })));
            assert_eq!(rx.read(&mut [0], false), Ok(1));
        }
    }

    #[test]
    fn closure_during_write_keeps_staged_bytes_unpublished() {
        let bytes = [AtomicU8::new(0)];
        let published = AtomicU32::new(0);
        let acknowledged = AtomicU32::new(0);
        let tx = RingWriter { bytes: &bytes, published: &published, readers: [&acknowledged] };
        let live = core::cell::Cell::new(true);
        assert_eq!(tx.write_checked(b"x", || live.replace(false)), Ok(None));
        assert_eq!(published.load(Relaxed), 0);
        assert_eq!(tx.write_checked(b"y", || false), Ok(None));
        assert_eq!(bytes[0].load(Relaxed), b'x');
        assert_eq!(tx.write(b"z"), Ok(1));
        assert_eq!(bytes[0].load(Relaxed), b'z');
    }

    #[test]
    fn closure_during_copy_discards_bytes_without_acknowledging() {
        let bytes = [AtomicU8::new(42)];
        let published = AtomicU32::new(1);
        let acknowledged = AtomicU32::new(0);
        let rx = RingReader { bytes: &bytes, published: &published, acknowledged: &acknowledged };
        let live = core::cell::Cell::new(true);
        let mut out = [7, 8];
        assert_eq!(rx.read_checked(&mut out, false, || live.replace(false)), Ok(None));
        assert_eq!(out, [0, 8]);
        assert_eq!(acknowledged.load(Relaxed), 0);
        published.store(99, Relaxed);
        assert_eq!(rx.read_checked(&mut out, false, || false), Ok(None));
    }

    #[test]
    fn broadcast_matches_independent_readers_across_wrap() {
        let bytes = [const { AtomicU8::new(0) }; 16];
        let published = AtomicU32::new(u32::MAX - 7);
        let positions = [const { AtomicU32::new(u32::MAX - 7) }; 3];
        let tx = RingWriter { bytes: &bytes, published: &published, readers: positions.each_ref() };
        let mut sent = 0usize;
        let mut received = [0usize; 3];
        let mut seed = 0x3154_ef29u32;
        for _ in 0..20_000 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let len = (seed >> 8) as usize % 24;
            let room = bytes.len() - (sent - received.iter().min().unwrap());
            assert_eq!(tx.room(), Ok(room));
            let i = seed as usize % 4;
            if i == 3 {
                let src: [u8; 24] = core::array::from_fn(|j| (sent + j) as u8);
                assert_eq!(tx.write(&src[..len]), Ok(room.min(len)));
                sent += room.min(len);
            } else {
                let rx = RingReader { bytes: &bytes, published: &published, acknowledged: &positions[i] };
                let peek = seed & 4 != 0;
                let mut dst = [0xaa; 24];
                let n = (sent - received[i]).min(len);
                assert_eq!(rx.available(), Ok(sent - received[i]));
                assert_eq!(rx.read(&mut dst[..len], peek), Ok(n));
                for (j, byte) in dst.into_iter().enumerate() {
                    assert_eq!(byte, if j < n { (received[i] + j) as u8 } else { 0xaa });
                }
                if !peek { received[i] += n; }
            }
        }
        assert!(sent > 10_000);
    }

    #[test]
    fn invalid_peer_position_cannot_publish_or_change_output() {
        let bytes = [const { AtomicU8::new(8) }; 8];
        let published = AtomicU32::new(0);
        let good = AtomicU32::new(0);
        let bad = AtomicU32::new(0);
        let tx = RingWriter { bytes: &bytes, published: &published, readers: [&good, &bad] };
        let rx = RingReader { bytes: &bytes, published: &bad, acknowledged: &good };
        for value in [9, 257, 1 << 31, u32::MAX - 8] {
            bad.store(value, Relaxed);
            let mut out = [3; 8];
            assert_eq!(tx.write(b"x"), Err(InvalidRingPosition));
            assert_eq!(rx.read(&mut out, false), Err(InvalidRingPosition));
            assert_eq!(out, [3; 8]);
            assert_eq!(published.load(Relaxed), 0);
            assert_eq!(good.load(Relaxed), 0);
            assert!(bytes.iter().all(|v| v.load(Relaxed) == 8));
        }
    }
}

#[cfg(all(test, not(loom)))]
mod byte_ring_fuzz;
