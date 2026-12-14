// SPDX-License-Identifier: GPL-2.0-only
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
            let head = AtomicU32::new(pos.wrapping_add(delta as u32));
            let cursor = AtomicU32::new(pos);
            let tx = Producer { bytes, head: &head, readers: [&cursor] };
            let rx = Consumer { bytes, head: &head, cursor: &cursor };
            let before = data.each_ref().map(|v| v.load(Relaxed));
            let mut out = [0xab; 40];
            let start = head.load(Relaxed);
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
                    assert_eq!(tx.write(&[1]), Err(InvalidCursor));
                }
            }
            assert_eq!(cursor.load(Relaxed), pos);
            assert_eq!(head.load(Relaxed), start);
            assert_eq!(before, data.each_ref().map(|v| v.load(Relaxed)));
        }
    }
}

#[test]
fn concurrent_peer_mutates_payload_head_and_acknowledgment() {
    // The remote writer controls the incoming bytes and the acknowledgment
    // of the opposite lane. Only bounds and local cursor progress are trusted.
    let incoming = [const { AtomicU8::new(0) }; 32];
    let outgoing = [const { AtomicU8::new(0) }; 32];
    let (head, ack) = (AtomicU32::new(0), AtomicU32::new(0));
    let (sent, read) = (AtomicU32::new(0), AtomicU32::new(0));
    let tx = Producer { bytes: &outgoing, head: &sent, readers: [&ack] };
    let rx = Consumer { bytes: &incoming, head: &head, cursor: &read };
    let (start, batch) = sync_channel(0);
    thread::scope(|scope| {
        let (incoming, head, ack, sent, read) = (&incoming, &head, &ack, &sent, &read);
        scope.spawn(move || {
            let mut seed = 0x45a1_d70c;
            for _ in 0..128 {
                batch.recv().unwrap();
                for _ in 0..256 {
                    let v = next(&mut seed);
                    incoming[v as usize % 32].store(v as u8, Relaxed);
                    let step = if v & 4 == 0 { v } else { v % 34 };
                    head.store(read.load(Relaxed).wrapping_add(step), Release);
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
