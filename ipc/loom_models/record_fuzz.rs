// SPDX-License-Identifier: GPL-2.0-only
// libFuzzer target: replays length-prefixed writes/reads through byte_ring.rs
// broadcast byte_rings and compares against independent byte queues.
#![no_main]

#[allow(dead_code)]
#[path = "../byte_ring.rs"]
mod byte_ring;
#[allow(dead_code)]
#[path = "../shared_region.rs"]
mod shared_region;
use std::{collections::VecDeque, sync::atomic::{AtomicU8, AtomicU32}};
use libfuzzer_sys::fuzz_target;

// Each input is a sequence of length-prefixed writes or bounded reads.
// Compare against independent byte queues, including failed whole writes.
fuzz_target!(|input: &[u8]| {
    let Some((&size, mut ops)) = input.split_first() else { return };
    let storage = [const { AtomicU8::new(0) }; 64];
    let bytes = &storage[..1 + usize::from(size % 64)];
    let start = if bytes.len().is_power_of_two() { u32::MAX } else { 0 };
    let head = AtomicU32::new(start);
    let cursors = [AtomicU32::new(start), AtomicU32::new(start)];
    let tx = byte_ring::RingWriter { bytes, head: &head, readers: cursors.each_ref() };
    let control = shared_region::RegionControl::new(0b111);
    let mut writer = true;
    let mut live = [true; 2];
    let mut queues = [VecDeque::new(), VecDeque::new()];
    while let Some((&op, rest)) = ops.split_first() {
        ops = rest;
        let len = usize::from(op & 63);
        if op == 0 {
            writer = false;
            control.depart(0);
        } else if matches!(op, 0x80 | 0xc0) {
            // A zero-length read drops this reader, even with outstanding data.
            let i = usize::from(op >> 6) & 1;
            live[i] = false;
            control.depart(1 + i as u32);
            queues[i].clear();
        } else if op < 128 {
            let Some((record, tail)) = ops.split_at_checked(len) else { break };
            ops = tail;
            if !writer {
                assert_eq!(tx.broadcast(&control, record), Ok(None));
            } else if op >= 64 || !live.iter().all(|&v| v) {
                let room = bytes.len() - queues[0].len().max(queues[1].len());
                let count = len.min(room);
                let expected = live.contains(&true).then_some(count);
                assert_eq!(tx.broadcast(&control, record), Ok(expected));
                for (q, active) in queues.iter_mut().zip(live) {
                    if active { q.extend(&record[..count]); }
                }
            } else {
                let fits = queues.iter().all(|q| q.len() + len <= bytes.len());
                assert_eq!(tx.write_all(record), Ok(fits));
                if fits {
                    for q in &mut queues { q.extend(record.iter().copied()); }
                }
            }
        } else {
            let i = usize::from(op >> 6) & 1;
            let rx = byte_ring::RingReader { bytes, head: &head, cursor: &cursors[i] };
            let q = &mut queues[i];
            let mut out = [0; 64];
            let n = len.min(q.len());
            let before = cursors[i].load(std::sync::atomic::Ordering::Relaxed);
            let result = rx.receive_broadcast(&control, 1 + i as u32, &mut out[..len]);
            if !writer || !live[i] {
                // Revoked endpoints cannot drain queued bytes or release space.
                assert_eq!(result, Ok(None));
                assert_eq!(out, [0; 64]);
                assert_eq!(cursors[i].load(std::sync::atomic::Ordering::Relaxed), before);
            } else {
                assert_eq!(result, Ok(Some(n)));
                assert!(out[..n].iter().copied().eq(q.drain(..n)));
            }
        }
        let members = u32::from(writer) | (u32::from(live[0]) << 1) | (u32::from(live[1]) << 2);
        assert_eq!(control.snapshot(), shared_region::RegionSnapshot { members, epoch: 4 - members.count_ones() });
        if live == [true, true] {
            assert_eq!(tx.room(), Ok(bytes.len() - queues[0].len().max(queues[1].len())));
        }
        for (i, cursor) in cursors.iter().enumerate() {
            if live[i] {
                let rx = byte_ring::RingReader { bytes, head: &head, cursor };
                assert_eq!(rx.available(), Ok(queues[i].len()));
            }
        }
    }
});
