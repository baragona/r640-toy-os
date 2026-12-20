// SPDX-License-Identifier: GPL-2.0-only
// Randomised tests for byte_ring.rs: hostile positions, a concurrently mutating peer
// and untrusted frame headers must keep bounds and local progress intact.
use super::*;
use std::{sync::mpsc::sync_channel, thread};

fn next(seed: &mut u32) -> u32 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 17;
    *seed ^= *seed << 5;
    *seed
}

#[test]
fn hostile_positions_preserve_bounds_and_failed_operations() {
    let mut seed = 0xa412_64e1;
    for capacity in [0, 1, 7, 8, 31, 32] {
        let data = [const { AtomicU8::new(0) }; 32];
        let bytes = &data[..capacity];
        for _ in 0..4000 {
            let pos = next(&mut seed);
            let pos = if seed & 1 == 0 { pos % 66 } else { pos };
            let delta = [0, 1, capacity, capacity+1, u32::MAX as usize, next(&mut seed) as usize][seed as usize % 6];
            let published = AtomicU32::new(pos.wrapping_add(delta as u32));
            let acknowledged = AtomicU32::new(pos);
            let tx = RingWriter { bytes, published: &published, readers: [&acknowledged] };
            let rx = RingReader { bytes, published: &published, acknowledged: &acknowledged };
            let before = data.each_ref().map(|v| v.load(Relaxed));
            let mut out = [0xab; 40];
            let start = published.load(Relaxed);
            // Model valid positions by walking forward at most one lap.
            let limit = if capacity.is_power_of_two() { 1u64 << 32 } else { 2 * capacity as u64 };
            let expected = (0..=capacity).find(|&n| (pos as u64) < limit
                && (pos as u64 + n as u64) % limit == start as u64);
            let result = rx.read(&mut out, true);
            assert_eq!(result.as_ref().ok().copied(), expected);
            match result {
                Ok(n) => {
                    assert!(n <= capacity);
                    assert_eq!(tx.room(), Ok(capacity - n));
                    assert!(out[n..].iter().all(|&v| v == 0xab));
                    assert_eq!(tx.write_all(&[1; 40]), Ok(false));
                }
                Err(_) => {
                    assert_eq!(out, [0xab; 40]);
                    assert_eq!(tx.write(&[1]), Err(InvalidRingPosition));
                }
            }
            assert_eq!(acknowledged.load(Relaxed), pos);
            assert_eq!(published.load(Relaxed), start);
            assert_eq!(before, data.each_ref().map(|v| v.load(Relaxed)));
        }
    }
}

#[test]
fn concurrent_peer_mutates_payload_and_positions() {
    // The remote writer controls the incoming bytes and the acknowledgment
    // of the opposite byte ring. Only bounds and local progress are trusted.
    let incoming = [const { AtomicU8::new(0) }; 32];
    let outgoing = [const { AtomicU8::new(0) }; 32];
    let (published, ack) = (AtomicU32::new(0), AtomicU32::new(0));
    let (sent, read) = (AtomicU32::new(0), AtomicU32::new(0));
    let tx = RingWriter { bytes: &outgoing, published: &sent, readers: [&ack] };
    let rx = RingReader { bytes: &incoming, published: &published, acknowledged: &read };
    let (start, batch) = sync_channel(0);
    thread::scope(|scope| {
        let (incoming, published, ack, sent, read) = (&incoming, &published, &ack, &sent, &read);
        scope.spawn(move || {
            let mut seed = 0x45a1_d70c;
            for _ in 0..128 {
                batch.recv().unwrap();
                for _ in 0..256 {
                    let v = next(&mut seed);
                    incoming[v as usize % 32].store(v as u8, Relaxed);
                    let step = if v & 4 == 0 { v } else { v % 34 };
                    published.store(read.load(Relaxed).wrapping_add(step), Release);
                    ack.store(sent.load(Relaxed).wrapping_sub(step), Release);
                }
            }
        });
        let (mut expected_read, mut expected_sent) = (0u32, 0u32);

        for _ in 0..128 {
            start.send(()).unwrap();
            for i in 0..256 {
                let mut out = [0xaa; 40];
                let peek = i % 3 == 0;
                let n = rx.read(&mut out, peek).unwrap_or(0);
                let m = tx.write(&[7; 40]).unwrap_or(0);
                if !peek { expected_read = expected_read.wrapping_add(n as u32); }
                expected_sent = expected_sent.wrapping_add(m as u32);
                assert!(n <= 32 && m <= 32 && out[n..].iter().all(|&v| v == 0xaa)
                    && read.load(Relaxed) == expected_read && sent.load(Relaxed) == expected_sent);
            }
        }
    });
}

#[test]
fn frame_entry_bounds_and_recovers_from_untrusted_headers() {
    let mut seed = 0xfa73_2194;
    for i in 0..8192 {
        let bytes = [const { AtomicU8::new(7) }; 16];
        let seen = if i % 8 == 0 { u32::MAX } else { next(&mut seed) };
        let delta = [0, 1, 1, next(&mut seed)][i % 4];
        let expected_position = seen.wrapping_add(delta);
        let published = AtomicU32::new(expected_position);
        let acknowledged = AtomicU32::new(seen);
        let n = [0, 1, 8, 12, 16, 17, u32::MAX, next(&mut seed)][next(&mut seed) as usize % 8];
        let length = AtomicU32::new(n);
        let tx = RingWriter { bytes: &bytes, published: &published, readers: [&acknowledged] };
        let rx = RingReader { bytes: &bytes, published: &published, acknowledged: &acknowledged };
        if delta != 0 {
            assert!(!tx.write_frame(&[2], &length, || panic!()));
            assert_eq!(length.load(Relaxed), n);
        }
        let mut out = [9; 20];
        let limit = if i % 3 == 0 { 10 } else { 20 };
        let result = rx.read_frame(&mut out[..limit], &length, |size| size >= 8);
        let mut expected = [9; 20];
        if delta == 0 { assert_eq!(result, Ok(None)); }
        else if delta == 1 && (8..=16).contains(&n) && n as usize <= limit {
            expected[..n as usize].fill(7);
            assert_eq!(result, Ok(Some(n as usize)));
        } else { assert_eq!(result, Err(InvalidRingPosition)); }
        assert_eq!(out, expected);
        assert_eq!(acknowledged.load(Relaxed), expected_position);
        assert!(!rx.frame_pending());
        assert!(!tx.write_frame(&[1; 17], &length, || panic!()));
        assert!(tx.write_frame(&[3], &length, || {}));
        assert_eq!(rx.read_frame(&mut out, &length, |_| true), Ok(Some(1)));
        assert_eq!(out[0], 3);
    }
}
