#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Ready bits are vCPU identifiers. A successful claim removes one bit until
/// the owner yields. Dropping a claim retires that vCPU.
pub struct RunQueue<const WORDS: usize>([AtomicUsize; WORDS]);

impl<const WORDS: usize> RunQueue<WORDS> {
    pub const fn new(ready: [usize; WORDS]) -> Self {
        assert!(WORDS > 0);
        let mut words = [const { AtomicUsize::new(0) }; WORDS];
        let mut i = 0;
        while i < WORDS {
            words[i] = AtomicUsize::new(ready[i]);
            i += 1;
        }
        Self(words)
    }

    pub fn claim(&self, eligible: [usize; WORDS], cursor: usize) -> Option<Turn<'_>> {
        let width = usize::BITS as usize;
        let first = (cursor / width) % WORDS;
        let upper = usize::MAX << (cursor % width);
        // Scan the starting word in two pieces so a frequently yielding low
        // vCPU cannot starve another bank of vCPUs.
        for distance in 0..=WORDS {
            let word = (first + distance) % WORDS;
            let mask = eligible[word]
                & if distance == 0 {
                    upper
                } else if distance == WORDS {
                    !upper
                } else {
                    usize::MAX
                };
            if mask == 0 {
                continue;
            }
            let ready = &self.0[word];
            let mut seen = ready.load(Ordering::Relaxed);
            while seen & mask != 0 {
                let slot = (seen & mask).trailing_zeros() as usize;
                let bit = 1 << slot;
                match ready.compare_exchange_weak(
                    seen,
                    seen & !bit,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        return Some(Turn {
                            ready,
                            bit,
                            id: word * width + slot,
                        })
                    }
                    Err(current) => seen = current,
                }
            }
        }
        None
    }
}

/// Filter VM-local queue words using the corresponding global vCPU IDs.
/// A bank may begin at any ID, including one beyond the first machine word.
pub fn eligible<const N: usize>(
    bases: &[usize; N],
    mut candidates: [usize; N],
    mut placed: impl FnMut(usize) -> bool,
    mut runnable: impl FnMut(usize, usize) -> bool,
) -> [usize; N] {
    for (bank, word) in candidates.iter_mut().enumerate() {
        // Placement is shared by all vCPUs of a VM. Skip the entire bank
        // before touching any of its admission or sleep state.
        if !placed(bank) {
            *word = 0;
            continue;
        }
        let mut pending = *word;
        while pending != 0 {
            let slot = pending.trailing_zeros() as usize;
            let bit = 1usize << slot;
            if !runnable(bank, bases[bank] + slot) { *word &= !bit; }
            pending &= !bit;
        }
    }
    candidates
}

/// Rotate through live threads assigned to one execution lane. A stable
/// assignment keeps two vCPUs from choosing the same thread between exits.
pub fn thread_for_turn(live: usize, lane: usize, lanes: usize, turn: usize) -> Option<usize> {
    let mut eligible = live & match (lane, lanes) {
        (0, 1) => usize::MAX,
        (0..=1, 2) => (usize::MAX / 3) << lane,
        _ => return None,
    };
    for _ in 0..turn.checked_rem(eligible.count_ones() as usize)? {
        eligible &= eligible - 1;
    }
    Some(eligible.trailing_zeros() as usize)
}

// A syscall can exit several times before the thread returns to user code.
// Keep a short run of turns on one thread, giving up the rest on a wait.
// The outer run queue still arbitrates between VMs on every exit.
const THREAD_TURNS: usize = 16;
pub fn next_runnable(live: usize, cursor: &mut usize, blocked: impl Fn(usize) -> bool) -> Option<usize> {
    // Resolve the starting rank once. Walk the remaining bits in circular
    // order so a bank of sleeping helpers takes one linear scan under lock.
    let first = thread_for_turn(live, 0, 1, *cursor / THREAD_TURNS)?;
    let mut pending = live.rotate_right(first as u32);
    while pending != 0 {
        let slot = (first + pending.trailing_zeros() as usize) % usize::BITS as usize;
        pending &= pending - 1;
        if !blocked(slot) {
            *cursor = cursor.wrapping_add(1);
            return Some(slot);
        }
        *cursor = cursor.wrapping_add(THREAD_TURNS - *cursor % THREAD_TURNS);
    }
    None
}

pub struct Turn<'a> {
    ready: &'a AtomicUsize,
    bit: usize,
    id: usize,
}
impl<'a> Turn<'a> {
    // The acquire on claim sees the previous owner's release on yield.
    // An earlier eligibility scan can predate that owner's decision to park.
    pub fn recheck(self, runnable: impl FnOnce(usize) -> bool) -> Option<Self> {
        if runnable(self.id) { return Some(self); }
        self.yield_now();
        None
    }

    pub fn id(&self) -> usize {
        self.id
    }
    pub fn yield_now(self) {
        self.ready.fetch_or(self.bit, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn placement_is_checked_once_per_bank_before_inspecting_vcpus() {
        let mut checked = [0; 3];
        let mut visited = Vec::new();
        let ready = eligible(
            &[0, 8, 72],
            [0xff, usize::MAX, 0b101],
            |bank| {
                checked[bank] += 1;
                bank != 1
            },
            |_, id| {
                visited.push(id);
                id != 72
            },
        );
        assert_eq!(checked, [1; 3]);
        assert_eq!(visited, [0, 1, 2, 3, 4, 5, 6, 7, 72, 74]);
        assert_eq!(ready, [0xff, 0, 0b100]);
    }

    #[test]
    fn sleeping_helpers_are_checked_once_even_across_counter_wrap() {
        let live = usize::MAX ^ 0b1010;
        for start in [0, 17, 123, usize::MAX - 16, usize::MAX] {
            let visited = core::cell::Cell::new(0usize);
            let mut cursor = start;
            assert_eq!(next_runnable(live, &mut cursor, |slot| {
                let bit = 1usize << slot;
                assert_eq!(visited.get() & bit, 0);
                visited.set(visited.get() | bit);
                true
            }), None);
            assert_eq!(visited.get(), live);
        }
    }

    #[test]
    fn thread_turns_are_bounded_and_waits_yield_immediately() {
        let mut cursor = 0;
        let live = 0b10101;
        for _ in 0..THREAD_TURNS {
            assert_eq!(next_runnable(live, &mut cursor, |_| false), Some(0));
        }
        assert_eq!(next_runnable(live, &mut cursor, |_| false), Some(2));
        assert_eq!(next_runnable(live, &mut cursor, |s| s == 2), Some(4));
        assert_eq!(next_runnable(live, &mut cursor, |_| true), None);
        assert_eq!(next_runnable(0, &mut cursor, |_| unreachable!()), None);
        cursor = usize::MAX;
        assert_eq!(next_runnable(0b101, &mut cursor, |s| s == 2), Some(0));
        assert_eq!(cursor, 1);
    }

    #[test]
    fn a_stale_ready_mask_cannot_claim_a_newly_parked_thread() {
        let queue = RunQueue::new([1]);
        let bells = Doorbells::<1>::new();
        let owner = queue.claim([1], 0).unwrap();
        let stale = [usize::from(!bells.is_sleeping(0))];
        bells.park_socket(0);
        owner.yield_now();
        let claim = || queue.claim(stale, 0)?.recheck(|id| !bells.is_sleeping(id));
        assert!(claim().is_none());
        assert!(bells.wake_socket(0));
        assert_eq!(claim().unwrap().id(), 0);
    }

    #[test]
    fn twenty_threads_rotate_on_two_disjoint_lanes() {
        let live = (1 << 20) - 1;
        for lane in 0..2 {
            for turn in 0..20 {
                assert_eq!(thread_for_turn(live, lane, 2, turn), Some(2 * (turn % 10) + lane));
            }
        }
        assert_eq!(thread_for_turn(0b10100, 1, 2, 0), None);
        assert_eq!(thread_for_turn(0b10100, 0, 2, 1), Some(4));
    }

    #[test]
    fn round_robin_crosses_word_boundaries_and_wraps() {
        let queue = RunQueue::new([1, 2, 4]);
        let width = usize::BITS as usize;
        for (cursor, expected) in [
            (1, width + 1),
            (width + 2, width * 2 + 2),
            (width * 2 + 3, 0),
        ] {
            let turn = queue.claim([usize::MAX; 3], cursor).unwrap();
            assert_eq!(turn.id(), expected);
            turn.yield_now();
        }
        assert!(queue.claim([0, 1, 1], 0).is_none());
    }
    #[test]
    fn an_owned_vcpu_is_unavailable_on_every_other_core() {
        let queue = RunQueue::new([0b111]);
        let a = queue.claim([0b011], 1).unwrap();
        assert_eq!(a.id(), 1);
        assert!(queue.claim([0b010], 0).is_none());
        let b = queue.claim([0b110], 1).unwrap();
        assert_eq!(b.id(), 2);
        a.yield_now();
        assert_eq!(queue.claim([0b110], 1).unwrap().id(), 1);
        b.yield_now();
        assert_eq!(queue.claim([0b100], 0).unwrap().id(), 2);
        assert!(queue.claim([0b110], 0).is_none());
    }
    #[test]
    fn concurrent_cores_never_claim_the_same_vcpu() {
        let queue = RunQueue::new([0b111]);
        let running = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for core in 0..4 {
                let queue = &queue;
                let running = &running;
                scope.spawn(move || {
                    let mut cursor = core;
                    for _ in 0..2000 {
                        let turn = loop {
                            if let Some(t) = queue.claim([0b111], cursor) {
                                break t;
                            }
                            std::thread::yield_now();
                        };
                        let bit = 1 << turn.id();
                        assert_eq!(running.fetch_or(bit, Ordering::SeqCst) & bit, 0);
                        std::thread::yield_now();
                        assert_ne!(running.fetch_and(!bit, Ordering::SeqCst) & bit, 0);
                        cursor = turn.id() + 1;
                        turn.yield_now();
                    }
                });
            }
        });
        assert_eq!(queue.0[0].load(Ordering::Relaxed), 0b111);
    }
}

// Both bits for a vCPU live in one atomic word so a signal racing with
// wait is either consumed immediately or leaves a wakeup pending.
pub const BELL_BANK_SLOTS: usize = u32::BITS as usize;
#[repr(align(128))]
pub struct Doorbells<const BANKS: usize> {
    pub epoch: AtomicU64,
    states: [AtomicU64; BANKS],
}
impl<const BANKS: usize> Doorbells<BANKS> {
    pub const fn new() -> Self {
        Self { epoch: AtomicU64::new(0), states: [const { AtomicU64::new(0) }; BANKS] }
    }
    fn slot(&self, id: usize) -> (&AtomicU64, u64) {
        (&self.states[id / BELL_BANK_SLOTS], 1u64 << (id % BELL_BANK_SLOTS))
    }
    pub fn sleeping(&self, bank: usize) -> u32 {
        self.states[bank].load(Ordering::Acquire) as u32
    }
    pub fn is_sleeping(&self, id: usize) -> bool {
        self.sleeping(id / BELL_BANK_SLOTS) & (1 << (id % BELL_BANK_SLOTS)) != 0
    }
    // Idle cores sample epoch before scanning all banks. A waker publishes
    // its state first and then changes the line observed by MONITOR/MWAIT.
    pub fn tick(&self) {
        self.epoch.fetch_add(1, Ordering::Release);
    }
    pub fn ring(&self, id: usize) {
        let (state, bit) = self.slot(id);
        let _ = state.fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
            Some((v & !bit) | (bit << BELL_BANK_SLOTS))
        });
        self.tick();
    }
    pub fn wait(&self, id: usize) {
        let (state, bit) = self.slot(id);
        let notified = bit << BELL_BANK_SLOTS;
        let _ = state.fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
            Some(if v & notified != 0 { v & !notified } else { v | bit })
        });
    }
    pub fn park_socket(&self, id: usize) {
        let (state, bit) = self.slot(id);
        state.fetch_or(bit, Ordering::AcqRel);
    }
    pub fn wake_socket(&self, id: usize) -> bool {
        let (state, bit) = self.slot(id);
        let parked = state.fetch_and(!bit, Ordering::AcqRel) & bit != 0;
        if parked { self.tick(); }
        parked
    }
}

#[cfg(test)]
#[test]
fn independent_parked_slots_and_early_notifications() {
    let bells = Doorbells::<4>::new();
    for id in [1, 32, 65, 127] { bells.wait(id); }
    bells.ring(65);
    bells.wait(65);
    assert_eq!([0, 1, 2, 3].map(|bank| bells.sleeping(bank)), [2, 1, 0, 1 << 31]);
    bells.park_socket(67);
    let before = bells.epoch.load(Ordering::Acquire);
    assert!(bells.wake_socket(67));
    assert_ne!(bells.epoch.load(Ordering::Acquire), before);
    assert!(!bells.wake_socket(67));
    assert_eq!(bells.sleeping(2), 0);
}

#[cfg(test)]
#[test]
fn wake_selects_the_correct_vcpu_above_the_first_word() {
    let bases = [0, 64];
    let candidates = [2, 2];
    let queue = RunQueue::new(candidates);
    let bells = Doorbells::<3>::new();
    let claim = || queue.claim(eligible(&bases, candidates, |_| true, |_, id| !bells.is_sleeping(id)), 0);
    bells.wait(1);
    bells.wait(65);
    assert!(claim().is_none());
    bells.ring(65);
    let turn = claim().unwrap();
    assert_eq!(bases[turn.id() / usize::BITS as usize] + turn.id() % usize::BITS as usize, 65);
    assert!(bells.is_sleeping(1));
}

// Only the vCPU holding the queue claim publishes its endpoint. A timer
// may observe a previous lease, so this can only filter expensive checks.
// The thread group still validates the current request before a wake.
#[repr(align(64))]
pub struct ReplyHint(AtomicUsize);

impl ReplyHint {
    pub const fn new() -> Self { Self(AtomicUsize::new(usize::MAX)) }

    pub fn publish(&self, endpoint: usize) {
        self.0.store(endpoint, Ordering::Release);
    }

    pub fn ready(&self, unread: impl FnOnce(usize) -> bool) -> bool {
        let endpoint = self.0.load(Ordering::Acquire);
        endpoint != usize::MAX && unread(endpoint)
    }
}

#[test]
fn reply_hint_tracks_the_last_parked_mailbox() {
    let hint = ReplyHint::new();
    assert!(!hint.ready(|_| panic!("unpublished mailbox")));
    hint.publish(0);
    assert!(hint.ready(|slot| slot == 0));
    hint.publish(67);
    assert!(!hint.ready(|slot| slot == 0));
    assert!(hint.ready(|slot| slot == 67));
}


// One published word per vCPU. Only the thread group decides whether a
// wait actually expired. Other clocks cannot be compared with the timer's
// monotonic sample, so visit them on every tick.
pub struct WaitHint(AtomicU64);

impl WaitHint {
    const IDLE: u64 = 0;
    const UNTIL_WAKE: u64 = u64::MAX;

    pub const fn new() -> Self { Self(AtomicU64::new(Self::IDLE)) }

    pub fn publish(&self, deadline: Option<(u64, u64)>) {
        let tick = match deadline {
            None => Self::UNTIL_WAKE,
            Some((1 | 6, end)) => end.clamp(1, Self::UNTIL_WAKE - 1),
            Some(_) => 1,
        };
        self.0.store(tick, Ordering::Release);
    }

    pub fn due(&self, ms: u64) -> bool {
        let tick = self.0.load(Ordering::Acquire);
        tick != Self::IDLE && tick != Self::UNTIL_WAKE && ms >= tick
    }

    pub fn parked(&self) -> bool { self.0.load(Ordering::Relaxed) != Self::IDLE }
    pub fn clear(&self) { self.0.store(Self::IDLE, Ordering::Relaxed); }
}

#[test]
fn futex_timer_skips_future_waits_and_handles_slot_reuse() {
    let hint = WaitHint::new();
    assert!(!hint.parked() && !hint.due(u64::MAX));
    hint.publish(None);
    assert!(hint.parked() && !hint.due(u64::MAX));
    for clock in [1, 6] {
        hint.publish(Some((clock, 100)));
        assert!(!hint.due(99));
        assert!(hint.due(100));
        hint.publish(Some((clock, u64::MAX)));
        assert!(hint.due(u64::MAX));
        hint.publish(Some((clock, 0)));
        assert!(hint.due(1));
    }
    hint.publish(Some((0, u64::MAX)));
    assert!(hint.due(1));
    hint.clear();
    assert!(!hint.due(100));
}
