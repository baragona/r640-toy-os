#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Run queue: per-vCPU ready bits and claim/yield used by the scheduler to pick the next vCPU, plus per-thread turn selection.
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Ready bits are vCPU identifiers. A successful claim removes one bit until
/// the owner yields. Dropping a claim retires that vCPU.
pub(crate) struct CpuRunQueue<const WORDS: usize>([AtomicUsize; WORDS]);

impl<const WORDS: usize> CpuRunQueue<WORDS> {
    pub(crate) const fn new(ready: [usize; WORDS]) -> Self {
        assert!(WORDS > 0);
        let mut words = [const { AtomicUsize::new(0) }; WORDS];
        let mut i = 0;
        while i < WORDS {
            words[i] = AtomicUsize::new(ready[i]);
            i += 1;
        }
        Self(words)
    }

    pub(crate) fn claim(&self, eligible: [usize; WORDS], cursor: usize) -> Option<QueueTurn<'_>> {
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
                let vcpu_index = (seen & mask).trailing_zeros() as usize;
                let bit = 1 << vcpu_index;
                match ready.compare_exchange_weak(
                    seen,
                    seen & !bit,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        return Some(QueueTurn {
                            ready,
                            bit,
                            id: word * width + vcpu_index,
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
pub(crate) fn eligible<const N: usize>(
    bases: &[usize; N],
    mut candidates: [usize; N],
    mut placed: impl FnMut(usize) -> bool,
    mut runnable: impl FnMut(usize, usize) -> bool,
) -> [usize; N] {
    for (vm_index, word) in candidates.iter_mut().enumerate() {
        // Placement is shared by all vCPUs of a VM. Skip the entire bank
        // before touching any of its admission or sleep state.
        if !placed(vm_index) {
            *word = 0;
            continue;
        }
        let mut pending = *word;
        while pending != 0 {
            let thread_index = pending.trailing_zeros() as usize;
            let bit = 1usize << thread_index;
            if !runnable(vm_index, bases[vm_index] + thread_index) { *word &= !bit; }
            pending &= !bit;
        }
    }
    candidates
}

/// A thread keeps its CPU assignment across exits. Limit the live set before
/// scheduling so a borrowed helper outside this process cannot be selected.
pub(crate) fn assigned_threads(
    live: impl Iterator<Item = usize> + Clone, limit: usize, assignment: usize, count: usize,
) -> impl Iterator<Item = usize> + Clone {
    live.take_while(move |&i| i < limit)
        .filter(move |&i| i.checked_rem(count) == Some(assignment))
}

// A syscall can exit several times before the thread returns to user code.
// Keep a short run of turns on one thread, giving up the rest on a wait.
// The outer run queue still arbitrates between VMs on every exit.
const THREAD_TURNS: usize = 16;
pub(crate) fn next_runnable(
    live: impl Iterator<Item = usize> + Clone, cursor: &mut usize, blocked: impl Fn(usize) -> bool,
) -> Option<usize> {
    let first = (*cursor / THREAD_TURNS).checked_rem(live.clone().count())?;
    for thread_index in live.clone().skip(first).chain(live.take(first)) {
        if !blocked(thread_index) {
            *cursor = cursor.wrapping_add(1);
            return Some(thread_index);
        }
        *cursor = cursor.wrapping_add(THREAD_TURNS - *cursor % THREAD_TURNS);
    }
    None
}

pub(crate) struct QueueTurn<'a> {
    ready: &'a AtomicUsize,
    bit: usize,
    id: usize,
}
impl<'a> QueueTurn<'a> {
    // The acquire on claim sees the previous owner's release on yield.
    // An earlier eligibility scan can predate that owner's decision to park.
    pub(crate) fn recheck(self, runnable: impl FnOnce(usize) -> bool) -> Option<Self> {
        if runnable(self.id) { return Some(self); }
        self.yield_now();
        None
    }

    pub(crate) fn id(&self) -> usize {
        self.id
    }
    pub(crate) fn yield_now(self) {
        self.ready.fetch_or(self.bit, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn indices(mask: usize) -> impl Iterator<Item = usize> + Clone {
        (0..usize::BITS as usize).filter(move |i| mask & (1 << i) != 0)
    }
    fn assigned_threads(mask: usize, limit: usize, assignment: usize, count: usize) -> usize {
        if limit > usize::BITS as usize { return 0; }
        super::assigned_threads(indices(mask), limit, assignment, count)
            .fold(0, |bits, i| bits | (1 << i))
    }
    fn thread_for_turn(mask: usize, turn: usize) -> Option<usize> {
        super::next_runnable(indices(mask), &mut (turn * THREAD_TURNS), |_| false)
    }
    fn next_runnable(mask: usize, cursor: &mut usize, blocked: impl Fn(usize) -> bool) -> Option<usize> {
        super::next_runnable(indices(mask), cursor, blocked)
    }

    #[test]
    fn assignments_span_multiple_words() {
        let live = super::assigned_threads(0..253, 251, 1, 3);
        let mut cursor = 0;
        assert_eq!(super::next_runnable(live.clone(), &mut cursor, |i| i < 250), Some(250));
        for _ in 1..THREAD_TURNS {
            assert_eq!(super::next_runnable(live.clone(), &mut cursor, |_| false), Some(250));
        }
        assert_eq!(super::next_runnable(live, &mut cursor, |_| false), Some(1));
    }

    #[test]
    fn assignments_partition_every_live_thread_once() {
        let width = usize::BITS as usize;
        for count in 1..=width {
            let mut seen = 0;
            for index in 0..count {
                let owned = assigned_threads(usize::MAX, width, index, count);
                assert_eq!(owned & seen, 0);
                assert_eq!(owned.trailing_zeros() as usize, index);
                seen |= owned;
            }
            assert_eq!(seen, usize::MAX);
        }
    }

    #[test]
    fn placement_is_checked_once_per_bank_before_inspecting_vcpus() {
        let mut checked = [0; 3];
        let mut visited = Vec::new();
        let ready = eligible(
            &[0, 8, 72],
            [0xff, usize::MAX, 0b101],
            |vm_index| {
                checked[vm_index] += 1;
                vm_index != 1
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
    fn blocked_helpers_yield_to_a_ready_sibling_on_the_same_cpu_assignment() {
        for cpu_assignments in [1, 2] {
            for cpu_assignment in 0..cpu_assignments {
                let mut cursor = 0;
                let live = assigned_threads(usize::MAX, 6, cpu_assignment, cpu_assignments);
                let ready = cpu_assignment + 2 * cpu_assignments;
                assert_eq!(next_runnable(live, &mut cursor, |thread_index| {
                    assert_eq!(thread_index % cpu_assignments, cpu_assignment);
                    assert!(thread_index < 6);
                    thread_index != ready
                }), Some(ready));
                assert_eq!(next_runnable(live, &mut cursor, |_| true), None);
            }
        }
        let width = usize::BITS as usize;
        assert_eq!(assigned_threads(usize::MAX, width, 0, 1), usize::MAX);
        for limit in [0, width + 1] {
            assert_eq!(assigned_threads(usize::MAX, limit, 0, 1), 0);
        }
        assert_eq!(assigned_threads(usize::MAX, width, 1, 1), 0);
    }

    #[test]
    fn sleeping_helpers_are_checked_once_even_across_counter_wrap() {
        let live = usize::MAX ^ 0b1010;
        for start in [0, 17, 123, usize::MAX - 16, usize::MAX] {
            let visited = core::cell::Cell::new(0usize);
            let mut cursor = start;
            assert_eq!(next_runnable(live, &mut cursor, |thread_index| {
                let bit = 1usize << thread_index;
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
        let queue = CpuRunQueue::new([1]);
        let bells = VcpuDoorbells::<1>::new();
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
    fn twenty_threads_rotate_on_two_disjoint_cpu_assignments() {
        let live = (1 << 20) - 1;
        for cpu_assignment in 0..2 {
            for turn in 0..20 {
                assert_eq!(thread_for_turn(assigned_threads(live, 20, cpu_assignment, 2), turn), Some(2 * (turn % 10) + cpu_assignment));
            }
        }
        assert_eq!(thread_for_turn(assigned_threads(0b10100, 5, 1, 2), 0), None);
        assert_eq!(thread_for_turn(assigned_threads(0b10100, 5, 0, 2), 1), Some(4));
    }

    #[test]
    fn round_robin_crosses_word_boundaries_and_wraps() {
        let queue = CpuRunQueue::new([1, 2, 4]);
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
    fn an_owned_vcpu_is_unavailable_on_every_other_cpu() {
        let queue = CpuRunQueue::new([0b111]);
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
    fn concurrent_cpus_never_claim_the_same_vcpu() {
        let queue = CpuRunQueue::new([0b111]);
        let running = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for cpu_index in 0..4 {
                let queue = &queue;
                let running = &running;
                scope.spawn(move || {
                    let mut cursor = cpu_index;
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

use toy_ipc::vcpu_doorbells;
pub(crate) use vcpu_doorbells::{VcpuDoorbells, DOORBELLS_PER_WORD};

#[cfg(test)]
#[test]
fn independent_parked_entries_and_early_notifications() {
    let bells = VcpuDoorbells::<4>::new();
    for id in [1, 32, 65, 127] { bells.wait(id); }
    bells.ring(65);
    bells.wait(65);
    assert_eq!([0, 1, 2, 3].map(|vm_index| bells.sleeping(vm_index)), [2, 1, 0, 1 << 31]);
    bells.park_socket(67);
    let before = bells.generation.load(Ordering::Acquire);
    assert!(bells.wake_socket(67));
    assert_ne!(bells.generation.load(Ordering::Acquire), before);
    assert!(!bells.wake_socket(67));
    assert_eq!(bells.sleeping(2), 0);
}

#[cfg(test)]
#[test]
fn wake_selects_the_correct_vcpu_above_the_first_word() {
    let bases = [0, 64];
    let candidates = [2, 2];
    let queue = CpuRunQueue::new(candidates);
    let bells = VcpuDoorbells::<3>::new();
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
pub(crate) struct ReplyHint(AtomicUsize);

impl ReplyHint {
    pub(crate) const fn new() -> Self { Self(AtomicUsize::new(usize::MAX)) }

    pub(crate) fn clear(&self) {
        self.0.store(usize::MAX, Ordering::Release);
    }

    pub(crate) fn publish(&self, endpoint: usize) {
        self.0.store(endpoint, Ordering::Release);
    }

    pub(crate) fn ready(&self, unread: impl FnOnce(usize) -> bool) -> bool {
        let endpoint = self.0.load(Ordering::Acquire);
        endpoint != usize::MAX && unread(endpoint)
    }
}

#[test]
fn reply_hint_tracks_the_last_parked_endpoint_index() {
    let hint = ReplyHint::new();
    assert!(!hint.ready(|_| panic!("unpublished endpoint_index")));
    hint.publish(0);
    assert!(hint.ready(|endpoint_index| endpoint_index == 0));
    hint.publish(67);
    assert!(!hint.ready(|endpoint_index| endpoint_index == 0));
    assert!(hint.ready(|endpoint_index| endpoint_index == 67));
}


// One published word per vCPU. Only the thread group decides whether a
// wait actually expired. Other clocks cannot be compared with the timer's
// monotonic sample, so visit them on every tick.
pub(crate) struct WaitHint(AtomicU64);

impl WaitHint {
    const IDLE: u64 = 0;
    const UNTIL_WAKE: u64 = u64::MAX;

    pub(crate) const fn new() -> Self { Self(AtomicU64::new(Self::IDLE)) }

    pub(crate) fn publish(&self, deadline: Option<(u64, u64)>) {
        let tick = match deadline {
            None => Self::UNTIL_WAKE,
            Some((1 | 6, end)) => end.clamp(1, Self::UNTIL_WAKE - 1),
            Some(_) => 1,
        };
        self.0.store(tick, Ordering::Release);
    }

    pub(crate) fn due(&self, ms: u64) -> bool {
        let tick = self.0.load(Ordering::Acquire);
        tick != Self::IDLE && tick != Self::UNTIL_WAKE && ms >= tick
    }

    pub(crate) fn parked(&self) -> bool { self.0.load(Ordering::Relaxed) != Self::IDLE }
    pub(crate) fn clear(&self) { self.0.store(Self::IDLE, Ordering::Relaxed); }
}

#[test]
fn futex_timer_skips_future_waits_and_handles_entry_reuse() {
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
