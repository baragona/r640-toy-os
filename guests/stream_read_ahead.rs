// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
use crate::link::channel::local_stream::{Stream, StreamError};

// Each socket owns this storage privately. A blocked writer can make room
// for a peer's last record without discarding bytes the application expects.
pub(super) struct ReadAhead {
    bytes: [u8; 128],
    len: usize,
}

impl ReadAhead {
    pub const fn new() -> Self { Self { bytes: [0;128], len: 0 } }
    pub fn write(&mut self, stream: &Stream<'_>, data: &[u8]) -> Result<usize, StreamError> {
        let result = stream.write(data);
        if self.len == 0 && matches!(result, Err(StreamError::WouldBlock)) {
            match stream.read(&mut self.bytes, false) {
                Ok(n) => self.len = n,
                Err(StreamError::WouldBlock) => (),
                Err(e) => return Err(e),
            }
        }
        result
    }

    pub fn readiness(&self, stream: &Stream<'_>) -> u32 {
        stream.readiness() | u32::from(self.len != 0)
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }
    pub fn read(&mut self, stream: &Stream<'_>, dst: &mut [u8], peek: bool) -> Result<usize, StreamError> {
        if self.len == 0 { return stream.read(dst, peek); }
        if stream.revoked() {
            self.clear();
            return Ok(0);
        }
        let n = dst.len().min(self.len);
        dst[..n].copy_from_slice(&self.bytes[..n]);
        if !peek {
            self.bytes.copy_within(n..self.len, 0);
            self.len -= n;
        }
        Ok(n)
    }
}

#[test]
fn concurrent_writers_can_finish_records_on_every_lane() {
    use crate::link::channel::{Page, local_stream::Lane};
    for lane in Lane::all() {
        let (a, b) = (Page::empty(), Page::empty());
        let (x, y) = (Stream::on(&a,&b,lane), Stream::on(&b,&a,lane));
        y.set_listening(true);
        x.connect().unwrap();
        assert!(y.accept());
        let (mut left, mut right) = (ReadAhead::new(), ReadAhead::new());
        let mut block = [0; 128];
        while x.write(&[1;128]).is_ok() {
            assert_eq!(y.write(&[2;128]), Ok(128));
        }
        assert!(matches!(left.write(&x, &[3;92]), Err(StreamError::WouldBlock)));
        assert_ne!(left.readiness(&x) & 1, 0);
        assert_eq!(right.write(&y, &[4;111]), Ok(111));
        assert_eq!(right.read(&y, &mut block, false), Ok(128));
        assert_eq!(block, [1;128]);
        assert_eq!(left.write(&x, &[3;92]), Ok(92));
        assert_eq!(left.read(&x, &mut block[..17], true), Ok(17));
        assert_eq!(left.read(&x, &mut block[..45], false), Ok(45));
        assert_eq!(left.read(&x, &mut block[45..], false), Ok(83));
        assert_eq!(block, [2;128]);
    }
}

#[test]
fn region_close_discards_pending_bytes_before_reuse() {
    use crate::link::channel::{Page, region::Control};
    let (a, b) = (Page::empty(), Page::empty());
    let control = Control::pair();
    let x = Stream::new(&a, &b).with_control(&control);
    let y = Stream::new(&b, &a).with_control(&control);
    y.set_listening(true);
    x.connect().unwrap();
    assert!(y.accept());
    let mut pending = ReadAhead::new();
    while x.write(&[0;128]).is_ok() {}
    assert_eq!(y.write(b"before"), Ok(6));
    assert!(matches!(pending.write(&x, b"x"), Err(StreamError::WouldBlock)));
    assert_eq!(pending.len, 6);
    control.depart(1);
    let mut out = [0;6];
    assert_eq!(pending.read(&x, &mut out, true), Ok(0));
    assert_eq!(pending.len, 0);
    assert_eq!(out, [0;6]);
}
