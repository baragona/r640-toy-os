// SPDX-License-Identifier: GPL-2.0-only
#[cfg(not(loom))]
compile_error!("run with RUSTFLAGS='--cfg loom'");

#[allow(dead_code)]
#[path = "../lane.rs"]
mod lane;
use loom::{sync::{Arc, atomic::{AtomicU8, AtomicU32}}, thread};

#[test]
fn publish_and_reuse_one_slot() {
    loom::model(|| {
        let shared = Arc::new(([AtomicU8::new(0)], AtomicU32::new(u32::MAX), AtomicU32::new(u32::MAX)));
        let peer = shared.clone();
        let reader = thread::spawn(move || {
            let (bytes, head, cursor) = &*peer;
            let rx = lane::Consumer { bytes, head, cursor };
            let mut out = [0];
            if rx.read(&mut out, false).unwrap() == 1 {
                assert_eq!(out, [1]);
                true
            } else {
                false
            }
        });
        let (bytes, head, cursor) = &*shared;
        let tx = lane::Producer { bytes, head, readers: [cursor] };
        assert!(tx.write_all(&[1]).unwrap());
        let reused = tx.write_all(&[2]).unwrap();
        let consumed = reader.join().unwrap();
        assert!(!reused || consumed);
        let rx = lane::Consumer { bytes, head, cursor };
        let mut out = [0];
        assert_eq!(rx.read(&mut out, false).unwrap(), usize::from(!consumed || reused));
        assert_eq!(out, [if reused { 2 } else if consumed { 0 } else { 1 }]);
    });
}

#[test]
fn fast_reader_cannot_release_a_slow_readers_slot() {
    loom::model(|| {
        let shared = Arc::new(([AtomicU8::new(0)], AtomicU32::new(0),
            AtomicU32::new(0), AtomicU32::new(0)));
        let (bytes, head, fast, slow) = &*shared;
        let tx = lane::Producer { bytes, head, readers: [fast, slow] };
        assert!(tx.write_all(&[1]).unwrap());
        let peer = shared.clone();
        let reader = thread::spawn(move || {
            let (bytes, head, _, cursor) = &*peer;
            let rx = lane::Consumer { bytes, head, cursor };
            let mut out = [0];
            assert_eq!(rx.read(&mut out, false), Ok(1));
            assert_eq!(out, [1]);
        });
        let rx = lane::Consumer { bytes, head, cursor: fast };
        let mut out = [0];
        assert_eq!(rx.read(&mut out, false), Ok(1));
        assert_eq!(out, [1]);
        let reused = tx.write_all(&[2]).unwrap();
        reader.join().unwrap();
        if !reused { assert!(tx.write_all(&[2]).unwrap()); }
        for cursor in [fast, slow] {
            let rx = lane::Consumer { bytes, head, cursor };
            assert_eq!(rx.read(&mut out, false), Ok(1));
            assert_eq!(out, [2]);
        }
    });
}
