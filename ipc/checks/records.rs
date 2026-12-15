// SPDX-License-Identifier: GPL-2.0-only
#![no_main]

#[allow(dead_code)]
#[path = "../lane.rs"]
mod lane;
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
    let tx = lane::Producer { bytes, head: &head, readers: cursors.each_ref() };
    let mut queues = [VecDeque::new(), VecDeque::new()];
    while let Some((&op, rest)) = ops.split_first() {
        ops = rest;
        let len = usize::from(op & 63);
        if op < 128 {
            let Some((record, tail)) = ops.split_at_checked(len) else { break };
            ops = tail;
            let fits = queues.iter().all(|q| q.len() + len <= bytes.len());
            assert_eq!(tx.write_all(record), Ok(fits));
            if fits {
                for q in &mut queues { q.extend(record.iter().copied()); }
            }
        } else {
            let i = usize::from(op >> 6) & 1;
            let rx = lane::Consumer { bytes, head: &head, cursor: &cursors[i] };
            let q = &mut queues[i];
            let mut out = [0; 64];
            let n = len.min(q.len());
            assert_eq!(rx.read(&mut out[..len], false), Ok(n));
            assert!(out[..n].iter().copied().eq(q.drain(..n)));
        }
        assert_eq!(tx.room(), Ok(bytes.len() - queues[0].len().max(queues[1].len())));
    }
});
