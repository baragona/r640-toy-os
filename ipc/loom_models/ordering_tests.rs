// SPDX-License-Identifier: GPL-2.0-only
// Loom models of IPC memory ordering: byte ring publication/reuse, region
// departures, doorbells, reply parking and futex wake registration.
#[cfg(not(loom))]
compile_error!("run with RUSTFLAGS='--cfg loom'");

use toy_ipc::byte_ring;
use loom::{sync::{Arc, atomic::{AtomicU8, AtomicU32}}, thread};

#[test]
fn publish_and_reuse_one_entry() {
    loom::model(|| {
        let shared = Arc::new(([AtomicU8::new(0)], AtomicU32::new(u32::MAX), AtomicU32::new(u32::MAX)));
        let peer = shared.clone();
        let reader = thread::spawn(move || {
            let (bytes, published, acknowledged) = &*peer;
            let rx = byte_ring::RingReader { bytes, published, acknowledged };
            let mut out = [0];
            if rx.read(&mut out, false).unwrap() == 1 {
                assert_eq!(out, [1]);
                true
            } else {
                false
            }
        });
        let (bytes, published, acknowledged) = &*shared;
        let tx = byte_ring::RingWriter { bytes, published, readers: [acknowledged] };
        assert!(tx.write_all(&[1]).unwrap());
        let reused = tx.write_all(&[2]).unwrap();
        let consumed = reader.join().unwrap();
        assert!(!reused || consumed);
        let rx = byte_ring::RingReader { bytes, published, acknowledged };
        let mut out = [0];
        assert_eq!(rx.read(&mut out, false).unwrap(), usize::from(!consumed || reused));
        assert_eq!(out, [if reused { 2 } else if consumed { 0 } else { 1 }]);
    });
}

#[test]
fn fast_reader_cannot_release_a_slow_readers_entry() {
    loom::model(|| {
        let shared = Arc::new(([AtomicU8::new(0)], AtomicU32::new(0),
            AtomicU32::new(0), AtomicU32::new(0)));
        let (bytes, published, fast, slow) = &*shared;
        let tx = byte_ring::RingWriter { bytes, published, readers: [fast, slow] };
        assert!(tx.write_all(&[1]).unwrap());
        let peer = shared.clone();
        let reader = thread::spawn(move || {
            let (bytes, published, _, acknowledged) = &*peer;
            let rx = byte_ring::RingReader { bytes, published, acknowledged };
            let mut out = [0];
            assert_eq!(rx.read(&mut out, false), Ok(1));
            assert_eq!(out, [1]);
        });
        let rx = byte_ring::RingReader { bytes, published, acknowledged: fast };
        let mut out = [0];
        assert_eq!(rx.read(&mut out, false), Ok(1));
        assert_eq!(out, [1]);
        let reused = tx.write_all(&[2]).unwrap();
        reader.join().unwrap();
        if !reused { assert!(tx.write_all(&[2]).unwrap()); }
        for acknowledged in [fast, slow] {
            let rx = byte_ring::RingReader { bytes, published, acknowledged };
            assert_eq!(rx.read(&mut out, false), Ok(1));
            assert_eq!(out, [2]);
        }
    });
}

use toy_ipc::shared_region;

#[test]
fn departing_reader_can_delay_only_the_racing_publication() {
    loom::model(|| {
        let control = Arc::new(shared_region::RegionControl::new(0b111));
        let bytes = [AtomicU8::new(1)];
        let published = AtomicU32::new(1);
        let live = AtomicU32::new(1);
        let stalled = AtomicU32::new(0);
        let tx = byte_ring::RingWriter { bytes: &bytes, published: &published, readers: [&live, &stalled] };
        let peer = control.clone();
        let exit = thread::spawn(move || peer.depart(2));
        let first = tx.broadcast(&control, &[2]).unwrap().unwrap();
        exit.join().unwrap();
        assert_eq!(control.snapshot(), shared_region::RegionSnapshot { members: 3, generation: 2 });
        assert_eq!(tx.broadcast(&control, &[2]), Ok(Some(1 - first)));
        let rx = byte_ring::RingReader { bytes: &bytes, published: &published, acknowledged: &live };
        let mut out = [0];
        assert_eq!(rx.read(&mut out, false), Ok(1));
        assert_eq!(out, [2]);
    });
}

#[test]
fn simultaneous_departures_advance_generation_once_per_member() {
    loom::model(|| {
        let control = Arc::new(shared_region::RegionControl::new(0b111));
        let peer = control.clone();
        let exit = thread::spawn(move || peer.depart(1));
        control.depart(0);
        control.depart(0);
        let state = control.snapshot();
        assert_eq!(state.members & 1, 0);
        assert_eq!(state.generation, 4 - state.members.count_ones());
        exit.join().unwrap();
        assert_eq!(control.snapshot(), shared_region::RegionSnapshot { members: 4, generation: 3 });
    });
}

#[test]
fn detaching_a_stalled_reader_never_releases_a_live_readers_entry() {
    loom::model(|| {
        let shared = Arc::new(([AtomicU8::new(1)], AtomicU32::new(0),
            AtomicU32::new(u32::MAX), AtomicU32::new(u32::MAX), shared_region::RegionControl::new(0b111)));
        let peer = shared.clone();
        let reader = thread::spawn(move || {
            let (bytes, published, acknowledged, _, _) = &*peer;
            let rx = byte_ring::RingReader { bytes, published, acknowledged };
            let mut out = [0];
            assert_eq!(rx.read(&mut out, false), Ok(1));
            assert_eq!(out, [1]);
        });
        let peer = shared.clone();
        let exit = thread::spawn(move || peer.4.depart(2));
        let (bytes, published, live, stalled, control) = &*shared;
        let tx = byte_ring::RingWriter { bytes, published, readers: [live, stalled] };
        let first = tx.broadcast(control, &[2]).unwrap().unwrap();
        reader.join().unwrap();
        exit.join().unwrap();
        assert_eq!(tx.broadcast(control, &[2]), Ok(Some(1 - first)));
        let mut out = [0];
        let rx = byte_ring::RingReader { bytes, published, acknowledged: live };
        assert_eq!(rx.read(&mut out, false), Ok(1));
        assert_eq!(out, [2]);
    });
}

#[test]
fn closing_a_pair_during_read_never_acknowledges_discarded_bytes() {
    loom::model(|| {
        let control = Arc::new(shared_region::RegionControl::new(0b11));
        let peer = control.clone();
        let exit = thread::spawn(move || peer.depart(0));
        let bytes = [AtomicU8::new(42)];
        let published = AtomicU32::new(1);
        let acknowledged = AtomicU32::new(0);
        let rx = byte_ring::RingReader { bytes: &bytes, published: &published, acknowledged: &acknowledged };
        let mut out = [0];
        let result = rx.read_checked(&mut out, false, || control.pair_live()).unwrap();
        exit.join().unwrap();
        match result {
            Some(1) => assert_eq!((out, rx.available()), ([42], Ok(0))),
            None => assert_eq!((out, rx.available()), ([0], Ok(1))),
            _ => panic!("unexpected partial read"),
        }
        assert_eq!(rx.read_checked(&mut out, false, || control.pair_live()), Ok(None));
    });
}

#[test]
fn closing_a_pair_during_publication_never_commits_a_discarded_write() {
    loom::model(|| {
        let control = Arc::new(shared_region::RegionControl::new(0b11));
        let bytes = [AtomicU8::new(0)];
        let published = AtomicU32::new(0);
        let acknowledged = AtomicU32::new(0);
        let tx = byte_ring::RingWriter { bytes: &bytes, published: &published, readers: [&acknowledged] };
        let peer = control.clone();
        let exit = thread::spawn(move || peer.depart(1));
        let result = tx.broadcast(&control, &[42]).unwrap();
        exit.join().unwrap();
        assert_eq!(tx.broadcast(&control, &[99]), Ok(None));
        let rx = byte_ring::RingReader { bytes: &bytes, published: &published, acknowledged: &acknowledged };
        let mut out = [0];
        match result {
            Some(1) => assert_eq!((rx.read(&mut out, false), out), (Ok(1), [42])),
            None => assert_eq!(rx.available(), Ok(0)),
            _ => panic!("unexpected partial write"),
        }
    });
}

#[test]
fn broadcast_checks_both_endpoints_even_when_the_region_stays_open() {
    for departing in [0, 1, 2] {
        loom::model(move || {
            let control = Arc::new(shared_region::RegionControl::new(0b111));
            let peer = control.clone();
            let exit = thread::spawn(move || peer.depart(departing));
            let bytes = [AtomicU8::new(42)];
            let published = AtomicU32::new(1);
            let acknowledged = AtomicU32::new(0);
            let rx = byte_ring::RingReader { bytes: &bytes, published: &published, acknowledged: &acknowledged };
            let mut out = [0];
            for invalid in [0, 32, u32::MAX] {
                assert_eq!(rx.receive_broadcast(&control, invalid, &mut out), Err(byte_ring::InvalidRingPosition));
            }
            let result = rx.receive_broadcast(&control, 1, &mut out).unwrap();
            exit.join().unwrap();
            assert!(!control.snapshot().closed());
            match result {
                Some(1) => assert_eq!((out, rx.available()), ([42], Ok(0))),
                None if departing != 2 => assert_eq!((out, rx.available()), ([0], Ok(1))),
                _ => panic!("unexpected broadcast result"),
            }
            assert_eq!(rx.receive_broadcast(&control, 1, &mut out),
                Ok((departing == 2).then_some(0)));
        });
    }
}

use toy_ipc::vcpu_doorbells;

#[test]
fn notification_racing_park_publishes_data_without_disturbing_neighbors() {
    use loom::sync::atomic::Ordering::Relaxed;
    loom::model(|| {
        let state = Arc::new((vcpu_doorbells::VcpuDoorbells::<2>::new(), AtomicU32::new(0)));
        state.0.wait(32);
        let sender = state.clone();
        let send = thread::spawn(move || {
            sender.1.store(42, Relaxed);
            sender.0.ring(63);
        });
        state.0.wait(63);
        // Check before joining. The doorbell itself must order the payload.
        if !state.0.is_sleeping(63) {
            assert_eq!(state.1.load(Relaxed), 42);
        }
        send.join().unwrap();
        assert_eq!(state.0.sleeping(1), 1);
    });
}

#[test]
fn a_retired_position_cannot_poison_a_surviving_broadcast() {
    use loom::sync::atomic::Ordering::Release;
    loom::model(|| {
        let pair = Arc::new((shared_region::RegionControl::new(0b111), AtomicU32::new(0)));
        let retired = pair.clone();
        let exit = thread::spawn(move || {
            retired.0.depart(1);
            // Observing this position also makes the departure visible.
            retired.1.store(u32::MAX - 1, Release);
        });
        let bytes = [AtomicU8::new(0)];
        let published = AtomicU32::new(0);
        let survivor = AtomicU32::new(0);
        let tx = byte_ring::RingWriter { bytes: &bytes, published: &published, readers: [&pair.1, &survivor] };
        let sent = tx.broadcast(&pair.0, &[42]).unwrap();
        exit.join().unwrap();
        if sent == Some(0) {
            assert_eq!(tx.broadcast(&pair.0, &[42]), Ok(Some(1)));
        } else {
            assert_eq!(sent, Some(1));
        }
        let rx = byte_ring::RingReader { bytes: &bytes, published: &published, acknowledged: &survivor };
        let mut out = [0];
        assert_eq!(rx.receive_broadcast(&pair.0, 2, &mut out), Ok(Some(1)));
        assert_eq!(out, [42]);
    });
}

#[test]
fn a_retired_writer_cannot_turn_closure_into_a_position_error() {
    use loom::sync::atomic::Ordering::Release;
    loom::model(|| {
        let pair = Arc::new((shared_region::RegionControl::new(0b111), AtomicU32::new(0)));
        let writer = pair.clone();
        let exit = thread::spawn(move || {
            writer.0.depart(0);
            writer.1.store(u32::MAX - 1, Release);
        });
        let bytes = [AtomicU8::new(42)];
        let acknowledged = AtomicU32::new(0);
        let rx = byte_ring::RingReader { bytes: &bytes, published: &pair.1, acknowledged: &acknowledged };
        let mut out = [0];
        let result = rx.receive_broadcast(&pair.0, 1, &mut out);
        exit.join().unwrap();
        assert!(matches!(result, Ok(None | Some(0))), "{result:?}");
        assert_eq!(out, [0]);
        assert_eq!(rx.receive_broadcast(&pair.0, 1, &mut out), Ok(None));
    });
}

use toy_ipc::reply_wait;

#[test]
fn racing_reply_cannot_leave_a_socket_parked() {
    use loom::sync::atomic::Ordering::{Acquire, Release};
    loom::model(|| {
        let shared = Arc::new((vcpu_doorbells::VcpuDoorbells::<1>::new(), AtomicU8::new(0), AtomicU32::new(0)));
        let server = shared.clone();
        let sender = thread::spawn(move || {
            server.2.store(1, Release);
            if reply_wait::needs_wake(&server.1) {
                server.0.wake_socket(0);
            }
        });
        shared.0.park_socket(0);
        if !reply_wait::arm(&shared.1, || shared.2.load(Acquire) != 0) {
            shared.0.wake_socket(0);
        }
        sender.join().unwrap();
        assert!(!shared.0.is_sleeping(0));
    });
}

#[test]
fn departing_reader_never_consumes_the_next_lap() {
    use loom::sync::atomic::Ordering::Relaxed;
    loom::model(|| {
        let shared = Arc::new((shared_region::RegionControl::new(0b111), [AtomicU8::new(1)],
            AtomicU32::new(1), AtomicU32::new(0), AtomicU32::new(1)));
        let writer = shared.clone();
        let reuse = thread::spawn(move || {
            let (control, bytes, published, slow, fast) = &*writer;
            control.depart(1);
            let tx = byte_ring::RingWriter { bytes, published, readers: [slow, fast] };
            assert_eq!(tx.broadcast(control, &[2]), Ok(Some(1)));
        });
        let (control, bytes, published, acknowledged, _) = &*shared;
        let rx = byte_ring::RingReader { bytes, published, acknowledged };
        let mut out = [0];
        match rx.receive_broadcast(control, 1, &mut out).unwrap() {
            Some(1) => assert_eq!((out, acknowledged.load(Relaxed)), ([1], 1)),
            None => assert_eq!((out, acknowledged.load(Relaxed)), ([0], 0)),
            other => panic!("unexpected read {other:?}"),
        }
        reuse.join().unwrap();
    });
}

#[test]
fn empty_futex_wake_cannot_miss_registration() {
    use loom::sync::atomic::{fence, Ordering::{Relaxed, SeqCst}};
    loom::model(|| {
        let pair = Arc::new((AtomicU32::new(0), AtomicU8::new(0)));
        let waiter = pair.clone();
        let registered = thread::spawn(move || {
            // Threads::call publishes under the group lock before comparing.
            waiter.1.store(1, Relaxed);
            fence(SeqCst);
            waiter.0.load(Relaxed) == 0
        });
        // User store followed by the guest kernel's MFENCE and bucket load.
        pair.0.store(1, Relaxed);
        let skipped = toy_linux_abi::guest_kernel_local_syscalls::futex_queue::private_result(
            129, 1, 0, || unreachable!(), || fence(SeqCst), || pair.1.load(Relaxed),
        ) == Some(0);
        assert!(!(registered.join().unwrap() && skipped));
    });
}

#[test]
fn frame_length_and_payload_stay_together_until_acknowledged() {
    loom::model(|| {
        let shared = Arc::new(([AtomicU8::new(0), AtomicU8::new(0)],
            AtomicU32::new(u32::MAX), AtomicU32::new(u32::MAX), AtomicU32::new(0)));
        let peer = shared.clone();
        let reader = thread::spawn(move || {
            let (bytes, published, acknowledged, length) = &*peer;
            let rx = byte_ring::RingReader { bytes, published, acknowledged };
            let mut out = [0; 2];
            let got = rx.read_frame(&mut out, length, |_| true).unwrap();
            if got.is_some() {
                assert_eq!(got, Some(2));
                assert_eq!(out, [1, 2]);
            }
            got.is_some()
        });
        let (bytes, published, acknowledged, length) = &*shared;
        let tx = byte_ring::RingWriter { bytes, published, readers: [acknowledged] };
        assert!(tx.write_frame(&[1, 2], length, || {}));
        let reused = tx.write_frame(&[3], length, || {});
        let consumed = reader.join().unwrap();
        assert!(!reused || consumed);
        let rx = byte_ring::RingReader { bytes, published, acknowledged };
        let mut out = [0; 2];
        let got = rx.read_frame(&mut out, length, |_| true).unwrap();
        assert_eq!((got, out), if reused { (Some(1), [3, 0]) }
            else if consumed { (None, [0, 0]) } else { (Some(2), [1, 2]) });
    });
}

#[test]
fn publication_cannot_strand_a_polling_guest() {
    use loom::sync::atomic::Ordering::{Acquire, Release};
    loom::model(|| {
        let state = Arc::new((reply_wait::PollWait::new(), AtomicU32::new(0)));
        let sender = state.clone();
        let publish = thread::spawn(move || {
            sender.1.store(1, Release);
            sender.0.notify();
        });
        state.0.park(|| state.1.load(Acquire) != 0);
        publish.join().unwrap();
        assert!(!state.0.is_parked());
        state.0.park(|| false);
        assert!(state.0.expire());
        assert!(!state.0.expire());
    });
}

#[test]
fn idle_scan_observes_work_or_a_changed_generation() {
    use loom::sync::atomic::Ordering::Acquire;
    loom::model(|| {
        let bells = Arc::new(vcpu_doorbells::VcpuDoorbells::<2>::new());
        bells.park_socket(33);
        let sender = bells.clone();
        let wake = thread::spawn(move || assert!(sender.wake_socket(33)));
        let before = bells.generation.load(Acquire);
        let idle = bells.is_sleeping(33);
        wake.join().unwrap();
        // A generation sampled after the wake must already expose the work.
        // Otherwise MONITOR's recheck or the subsequent store wakes us.
        assert!(!idle || bells.generation.load(Acquire) != before);
    });
}

#[test]
fn request_only_parking_survives_ticks_but_never_loses_a_send() {
    use loom::sync::atomic::Ordering::{Acquire, Release};
    loom::model(|| {
        let state = Arc::new((reply_wait::PollWait::new(), AtomicU32::new(0)));
        let sender = state.clone();
        let publish = thread::spawn(move || {
            sender.1.store(1, Release);
            sender.0.notify();
        });
        state.0.park_until_request(|| state.1.load(Acquire) != 0);
        assert!(!state.0.expire());
        publish.join().unwrap();
        assert!(!state.0.is_parked());
        state.0.park_until_request(|| false);
        assert!(!state.0.expire());
        assert!(state.0.is_parked());
        assert!(state.0.notify());
    });
}

#[test]
fn reply_credit_publishes_mapping_pins() {
    use loom::sync::atomic::Ordering::{Acquire, Relaxed};
    loom::model(|| {
        let ring = Arc::new(([AtomicU8::new(7)], AtomicU32::new(0),
            AtomicU32::new(u32::MAX), AtomicU32::new(1), AtomicU32::new(0)));
        let consumer = ring.clone();
        let monitor = thread::spawn(move || {
            let (bytes, published, acknowledged, length, pins) = &*consumer;
            let rx = byte_ring::RingReader { bytes, published, acknowledged };
            let result = rx.consume_frame(&mut [0], length, |_| true, |frame| {
                assert_eq!(frame, &[7]);
                assert_eq!(acknowledged.load(Relaxed), u32::MAX);
                pins.store(1, Relaxed);
            });
            assert_eq!(result, Ok(Some(())));
        });
        if ring.2.load(Acquire) == 0 {
            assert_eq!(ring.4.load(Relaxed), 1);
        }
        monitor.join().unwrap();
    });
}
