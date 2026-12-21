// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Private per-socket read-ahead buffer that drains stream connections so a blocked
// peer can finish a full RPC write; plus tests for multi-connection writers.
use super::{byte_ring::RingTransfer, SOCKET_PAYLOAD, local_stream::{LocalStream, StreamError}};

// Each socket owns this storage privately. A blocked writer can make room
// for one full peer RPC, even when the shared connection holds only a fraction
// of it. Preserve the prefix across retries until the application reads.
pub struct ReadAhead {
    bytes: [u8; SOCKET_PAYLOAD],
    len: usize,
}

impl ReadAhead {
    pub const fn new() -> Self { Self { bytes: [0; SOCKET_PAYLOAD], len: 0 } }
    // The peer may still be blocked after our last write completes. Move
    // full connections into the socket buffer even when the owner is off CPU.
    pub fn refill(&mut self, stream: &LocalStream<'_>) -> bool {
        if self.len == self.bytes.len() || !stream.incoming_full() { return false; }
        let Ok(n) = stream.read(&mut self.bytes[self.len..], false) else { return false; };
        self.len += n;
        n != 0
    }

    /// Count privately buffered bytes and the peer's validated publication once.
    pub fn unread_bytes(&self, stream: &LocalStream<'_>) -> Option<i32> {
        i32::try_from(stream.unread_bytes(self.len)?).ok()
    }

    pub fn readiness(&self, stream: &LocalStream<'_>) -> u32 {
        self.readiness_with_position(stream).0
    }

    pub fn readiness_with_position(&self, stream: &LocalStream<'_>) -> (u32, u32) {
        let (ready, published) = stream.readiness_with_position();
        (ready | u32::from(self.len != 0), published)
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }
    pub fn read(&mut self, stream: &LocalStream<'_>, dst: &mut [u8], peek: bool) -> Result<usize, StreamError> {
        self.read_progress(stream, dst, peek).map(|read| read.bytes)
    }

    pub fn read_progress(&mut self, stream: &LocalStream<'_>, dst: &mut [u8], peek: bool)
        -> Result<RingTransfer, StreamError>
    {
        if self.len == 0 { return stream.read_progress(dst, peek); }
        if stream.revoked() {
            self.clear();
            return Ok(RingTransfer::default());
        }
        let n = dst.len().min(self.len);
        let exhausted = !peek && n == self.len && stream.readiness() & 1 == 0;
        dst[..n].copy_from_slice(&self.bytes[..n]);
        if !peek {
            self.bytes.copy_within(n..self.len, 0);
            self.len -= n;
        }
        Ok(RingTransfer { bytes: n, exhausted })
    }
}

#[test]
fn concurrent_writers_can_finish_records_on_every_stream_id() {
    use super::local_stream::{StreamEndpoints, StreamId};
    for stream_id in StreamId::all() {
        let (a, b) = (StreamEndpoints::EMPTY, StreamEndpoints::EMPTY);
        let (x, y) = (LocalStream::on(&a,&b,stream_id), LocalStream::on(&b,&a,stream_id));
        y.set_listening(true);
        x.connect().unwrap();
        assert!(y.accept());
        let (mut left, mut right) = (ReadAhead::new(), ReadAhead::new());
        let mut block = [0; 128];
        while x.write(&[1;128]).is_ok() {
            assert_eq!(y.write(&[2;128]), Ok(128));
        }
        assert!(matches!(x.write(&[3;92]), Err(StreamError::WouldBlock)));
        assert!(left.refill(&x));
        assert_ne!(left.readiness(&x) & 1, 0);
        assert_eq!(y.write(&[4;111]), Ok(111));
        assert_eq!(right.read(&y, &mut block, false), Ok(128));
        assert_eq!(block, [1;128]);
        assert_eq!(x.write(&[3;92]), Ok(92));
        assert_eq!(left.read(&x, &mut block[..17], true), Ok(17));
        assert_eq!(left.read(&x, &mut block[..45], false), Ok(45));
        assert_eq!(left.read(&x, &mut block[45..], false), Ok(83));
        assert_eq!(block, [2;128]);
    }
}

#[test]
fn region_close_discards_pending_bytes_before_reuse() {
    use super::{local_stream::StreamEndpoints, shared_region::RegionControl};
    let (a, b) = (StreamEndpoints::EMPTY, StreamEndpoints::EMPTY);
    let control = RegionControl::pair();
    let x = LocalStream::new(&a, &b).with_control(&control);
    let y = LocalStream::new(&b, &a).with_control(&control);
    y.set_listening(true);
    x.connect().unwrap();
    assert!(y.accept());
    let mut pending = ReadAhead::new();
    while x.write(&[0;128]).is_ok() {}
    while y.write(&[1;128]).is_ok() {}
    assert!(matches!(x.write(b"x"), Err(StreamError::WouldBlock)));
    assert!(pending.refill(&x));
    assert!(pending.len > 0);
    control.depart(1);
    let mut out = [0;6];
    assert_eq!(pending.read(&x, &mut out, true), Ok(0));
    assert_eq!(pending.len, 0);
    assert_eq!(out, [0;6]);
}

#[test]
fn simultaneous_full_rpc_writes_finish_before_either_application_reads() {
    use super::local_stream::{StreamEndpoints, StreamId};
    for stream_id in StreamId::all() {
        let (a, b) = (StreamEndpoints::EMPTY, StreamEndpoints::EMPTY);
        let x = LocalStream::on(&a, &b, stream_id);
        let y = LocalStream::on(&b, &a, stream_id);
        y.set_listening(true);
        x.connect().unwrap();
        assert!(y.accept());
        let mut left = ReadAhead::new();
        let mut right = ReadAhead::new();
        let data: [u8; SOCKET_PAYLOAD] = core::array::from_fn(|i| i as u8);
        let mut reverse = data;
        reverse.reverse();
        let (mut sent, mut returned) = (0, 0);
        for _ in 0..=data.len() {
            for (stream, bytes, pos) in [
                (&x, &data, &mut sent),
                (&y, &reverse, &mut returned),
            ] {
                match stream.write(&bytes[*pos..]) {
                    Ok(n) => *pos += n,
                    Err(StreamError::WouldBlock) => (),
                    Err(e) => panic!("{e:?}"),
                }
            }
            left.refill(&x);
            right.refill(&y);
            if sent == data.len() && returned == data.len() { break; }
        }
        assert_eq!((sent, returned), (data.len(), data.len()));
        for (mut buffer, stream, expected) in [(left, x, reverse), (right, y, data)] {
            let mut dst = [0; SOCKET_PAYLOAD];
            let mut pos = 0;
            while pos < dst.len() {
                let n = buffer.read(&stream, &mut dst[pos..], false).unwrap();
                assert!(n > 0);
                pos += n;
            }
            assert_eq!(dst, expected);
        }
    }
}
