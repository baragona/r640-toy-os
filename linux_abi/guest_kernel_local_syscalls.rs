// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Syscalls the guest kernel completes in-guest without a monitor exit (identity,
// clocks, signal masks/actions, uname, ...) plus guest kernel memory constants.

use crate::LAUNCH;
#[derive(Default)]
#[repr(C, align(16))]
pub struct ThreadContext {
    pub tid: u64,
    pub clear_tid: u64,
    pub signal_mask: u64,
    pub pid: u32,
    pub parent_pid: u32,
}

// x86-64 siginfo_t for kill and tgkill. Keep all union padding zero.
pub const SIGINFO_BYTES: usize = 128;
pub const SI_USER: i32 = 0;
pub const SI_TKILL: i32 = -6;
pub fn sender_info(number: u64, code: i32, pid: u32) -> [u8; SIGINFO_BYTES] {
    let mut info = [0; SIGINFO_BYTES];
    info[..4].copy_from_slice(&(number as u32).to_le_bytes());
    info[8..12].copy_from_slice(&code.to_le_bytes());
    info[16..20].copy_from_slice(&pid.to_le_bytes());
    info[20..24].copy_from_slice(&USER_ID.to_le_bytes());
    info
}

// x86-64 kernel_sigaction: handler, flags, restorer, and one signal-mask word.
pub type SignalAction = [u8; 32];
pub const SIGNAL_COUNT: usize = 64;
// Supervisor-only guest address, privately backed for each Linux VM.
pub const PROCESS_MEMORY_MIB: usize = match LAUNCH.process_memory_mib {
    None => 128,
    Some(value) => match usize::from_str_radix(value, 10) {
        // Smaller layouts have fixed guest kernel offsets. The split layout
        // covers up to two page directories in whole 2 MiB banks.
        Ok(mib @ (128 | 384 | 448)) => mib,
        Ok(mib @ 512..=2048) if mib % 2 == 0 => mib,
        _ => panic!("unsupported prefork memory size"),
    }
};
pub const LARGE_PROCESS: bool = PROCESS_MEMORY_MIB > 128;
// The access byte follows the contiguous base field in each GDT descriptor.
pub const TSS_BASE_MASK: usize = 0x00ff_ffff;
// At most 256 leaf tables live below the guest kernel. Larger banks split the tables.
pub const GUEST_KERNEL_ENTRY: usize = match PROCESS_MEMORY_MIB {
    128 => 0x80000,
    384 => 0xc8000,
    448 => 0xe8000,
    _ => 0x106000,
};
// The vDSO follows the monitor clock page after the five guest kernel pages.
pub const VDSO: usize = GUEST_KERNEL_ENTRY + 6 * 4096;
// Keep a fixed prefix. The monitor places additional guarded trap stacks
// outside it, independently of the process's thread budget.
pub const SIGNAL_ACTIONS: usize = GUEST_KERNEL_ENTRY + 17 * 4096;
pub type SignalDispositions = [SignalAction; SIGNAL_COUNT];
pub fn action_offset(signal: u64, installing: bool) -> Option<usize> {
    if installing && matches!(signal, 9 | 19) { return None; }
    let index = usize::try_from(signal.checked_sub(1)?).ok()?;
    (index < SIGNAL_COUNT).then(|| index * size_of::<SignalAction>())
}

// Only an actual disposition exchange needs the serialized copy path.
pub fn signal_action(signal: u64, input: u64, output: u64, size: u64,
    exchange: impl FnOnce(usize) -> bool) -> i64 {
    if size != 8 { return -22; }
    let Some(offset) = action_offset(signal, input != 0) else { return -22 };
    if input == 0 && output == 0 || exchange(offset) { 0 } else { -14 }
}

#[test]
fn signal_action_dispatch_checks_before_requesting_a_copy() {
    for signal in (0..=65).chain([u64::MAX]) {
        let valid = (1..=64).contains(&signal);
        let install = valid && !matches!(signal, 9 | 19);
        assert_eq!(signal_action(signal, 0, 0, 8, |_| panic!()), if valid { 0 } else { -22 });
        assert_eq!(signal_action(signal, 1, 1, 7, |_| panic!()), -22);
        for input in [0, 1] {
            let allowed = if input == 0 { valid } else { install };
            for copied in [false, true] {
                let result = signal_action(signal, input, 1, 8, |offset| {
                    assert!(allowed);
                    assert_eq!(offset, (signal as usize - 1) * 32);
                    copied
                });
                assert_eq!(result, if !allowed { -22 } else if copied { 0 } else { -14 });
            }
        }
    }
}

// Shared by the guest kernel entry stub, monitor dispatch and exit profiler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum CopyOp {
    Output = 0x4000_a400,
    ExchangeWord = 0x4000_a100,
}

impl CopyOp {
    pub fn decode(leaf: u64) -> Option<Self> {
        match u32::try_from(leaf).ok()? {
            n if n == Self::Output as u32 => Some(Self::Output),
            n if n == Self::ExchangeWord as u32 => Some(Self::ExchangeWord),
            _ => None,
        }
    }
}

#[test]
fn copy_operations_require_exact_leaf_values() {
    for op in [CopyOp::Output, CopyOp::ExchangeWord] {
        assert_eq!(CopyOp::decode(op as u64), Some(op));
        for bit in 0..64 {
            assert_eq!(CopyOp::decode(op as u64 ^ (1 << bit)), None);
        }
    }
    assert_eq!(CopyOp::decode(CLOCK_SAMPLE as u64), None);
}

// Same read-only page used by the vDSO. Each timestamp is independent.
pub const CLOCK_PAGE: usize = VDSO - 4096;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
#[repr(C, align(4096))]
pub struct ClockPage {
    pub monotonic_ms: AtomicU64,
    pub realtime_ms: AtomicU64,
}
const _: () = assert!(size_of::<ClockPage>() == 4096
    && core::mem::offset_of!(ClockPage, realtime_ms) == 8);

impl ClockPage {
    pub const fn new() -> Self {
        Self { monotonic_ms: AtomicU64::new(0), realtime_ms: AtomicU64::new(0) }
    }

    pub fn sample(&self, source: u32) -> (u64, u32) {
        let ms = match source {
            0 => self.realtime_ms.load(Relaxed),
            1 => self.monotonic_ms.load(Relaxed),
            _ => return (u64::MAX, 0),
        };
        if source == 0 && ms == 0 { return (u64::MAX, 0); }
        (ms / 1000, (ms % 1000) as u32 * 1_000_000)
    }
}

#[test]
fn published_clock_distinguishes_unset_wall_time_from_boot() {
    let clock = ClockPage::new();
    assert_eq!(clock.sample(0), (u64::MAX, 0));
    assert_eq!(clock.sample(1), (0, 0));
    clock.monotonic_ms.store(1001, Relaxed);
    clock.realtime_ms.store(4_500_000_000_999, Relaxed);
    assert_eq!(clock.sample(1), (1, 1_000_000));
    assert_eq!(clock.sample(0), (4_500_000_000, 999_000_000));
    assert_eq!(clock.sample(3), (u64::MAX, 0));
}

// Thread CPU time (ECX = 3). EDX:EAX returns seconds, EBX nanoseconds.
pub const CLOCK_SAMPLE: u32 = 0x4000_a300;
pub const TIMES: u64 = 100;
pub const CLOCK_TICKS_PER_SECOND: u64 = 100;
pub const CLOCK_GETTIME: u64 = 228;
pub const CLOCK_GETRES: u64 = 229;

// The monitor quantizes all guest clock samples to whole milliseconds.
use crate::clock_resolution;

pub fn clock_getres(id: u64, dst: u64, write: impl FnOnce(u64, u64, u64) -> bool) -> i64 {
    if id >= 32 || clock_resolution::SUPPORTED & (1 << id) == 0 { return -22; }
    if dst == 0 || write(dst, 0, clock_resolution::NANOS) { 0 } else { -14 }
}

#[test]
fn clock_resolution_uses_guest_precision_and_allows_a_null_result() {
    assert!(handles_syscall(CLOCK_GETRES));
    for id in [0, 1, 3, 4, 6] {
        assert_eq!(clock_getres(id, 42, |d, s, ns| (d,s,ns) == (42,0,1_000_000)), 0);
        assert_eq!(clock_getres(id, 0, |_,_,_| panic!()), 0);
    }
    assert_eq!(clock_getres(9, 0, |_,_,_| panic!()), -22);
    assert_eq!(clock_getres(1, 42, |_,_,_| false), -14);
}
pub const GETTIMEOFDAY: u64 = 96;
pub const TIME: u64 = 201;

pub fn gettimeofday(tv: u64, tz: u64, sample: impl FnOnce(u32) -> (u64, u32),
    mut copy: impl FnMut(u64, &[u8]) -> bool) -> i64 {
    if tv != 0 {
        let (seconds, nanos) = sample(0);
        if seconds == u64::MAX { return -22; }
        let mut timeval = [0; 16];
        timeval[..8].copy_from_slice(&seconds.to_le_bytes());
        timeval[8..].copy_from_slice(&u64::from(nanos / 1000).to_le_bytes());
        if !copy(tv, &timeval) { return -14; }
    }
    // Linux struct timezone is two signed 32-bit fields. The guest uses UTC.
    if tz != 0 {
        // The checked copy accepts sources on the current guest kernel stack.
        let mut timezone = [0; 8];
        if !copy(tz, core::hint::black_box(&mut timezone)) { return -14; }
    }
    0
}

#[test]
fn timeval_uses_realtime_microseconds_and_checked_optional_outputs() {
    assert!(handles_syscall(GETTIMEOFDAY));
    assert_eq!(gettimeofday(1, 2, |clock| { assert_eq!(clock, 0); (19, 250_999) }, |dst, data| {
        match dst {
            1 => data[..8] == 19u64.to_le_bytes() && data[8..] == 250u64.to_le_bytes(),
            2 => data == [0; 8],
            _ => false,
        }
    }), 0);
    assert_eq!(gettimeofday(0, 0, |_| panic!(), |_, _| panic!()), 0);
    assert_eq!(gettimeofday(0, 1, |_| panic!(), |_, _| false), -14);
    assert_eq!(gettimeofday(1, 0, |_| (19, 0), |_, _| false), -14);
}

// x86-64 Linux reports elapsed time in USER_HZ (100 Hz). Process and
// child CPU accounting are currently unavailable in the guest.
pub fn times(dst: u64, sample: (u64, u32), copy: impl FnOnce(u64, &[u8; 32]) -> bool) -> i64 {
    let (seconds, nanos) = sample;
    if seconds == u64::MAX { return -22; }
    // Keep the record on the trap stack for the checked COPY_OUT fallback.
    let record = [0; 32];
    if dst != 0 && !copy(dst, core::hint::black_box(&record)) { return -14; }
    let partial_ticks = u64::from(nanos) / (1_000_000_000 / CLOCK_TICKS_PER_SECOND);
    seconds.wrapping_mul(CLOCK_TICKS_PER_SECOND).wrapping_add(partial_ticks) as i64
}

#[test]
fn times_returns_elapsed_ticks_and_checks_optional_tms() {
    assert!(handles_syscall(TIMES));
    assert_eq!(times(0, (2, 9_999_999), |_, _| panic!()), 200);
    assert_eq!(times(7, (2, 10_000_000), |dst, buf| dst == 7 && *buf == [0; 32]), 201);
    assert_eq!(times(7, (2, 0), |_, _| false), -14);
}

pub fn clock_gettime(id: u64, dst: u64, sample: impl FnOnce(u32) -> (u64, u32),
    write: impl FnOnce(u64, u64, u64) -> bool) -> i64 {
    // No clock discipline in the guest, so MONOTONIC_RAW uses MONOTONIC.
    let source = match id { 0 | 3 => id as u32, 1 | 4 | 6 => 1, _ => return -22 };
    let (seconds, nanos) = sample(source);
    if seconds == u64::MAX { return -22; }
    if write(dst, seconds, u64::from(nanos)) { 0 } else { -14 }
}

#[test]
fn clock_ids_select_a_single_sample_and_propagate_copy_failures() {
    assert!(handles_syscall(CLOCK_GETTIME));
    for (id, source) in [(0, 0), (1, 1), (3, 3), (4, 1), (6, 1)] {
        assert_eq!(clock_gettime(id, 42, |s| { assert_eq!(s, source); (9, 17) },
            |dst, s, ns| (dst, s, ns) == (42, 9, 17)), 0);
    }
    assert_eq!(clock_gettime(1 << 32, 0, |_| panic!(), |_, _, _| panic!()), -22);
    assert_eq!(clock_gettime(0, 0, |_| (u64::MAX, 0), |_, _, _| panic!()), -22);
    assert_eq!(clock_gettime(1, 0, |_| (1, 0), |_, _, _| false), -14);
}

pub fn time(dst: u64, seconds: u64, write: impl FnOnce(u64, u64) -> bool) -> i64 {
    if seconds == u64::MAX { return -22; }
    if dst != 0 && !write(dst, seconds) { return -14; }
    seconds as i64
}

#[test]
fn time_optionally_copies_the_same_unix_time_it_returns() {
    assert!(handles_syscall(TIME));
    assert_eq!(time(0, 1, |_, _| panic!()), 1);
    assert_eq!(time(42, 1, |dst, sec| (dst, sec) == (42, 1)), 1);
    for dst in [0x200000 - 4, u64::MAX] {
        assert_eq!(time(dst, 1, |_, _| false), -14);
    }
    assert_eq!(time(42, u64::MAX, |_, _| panic!()), -22);
}

pub fn signal_mask(how: u64, input: u64, output: u64, size: u64, thread: &mut ThreadContext,
    exchange: impl FnOnce(u64, u64, u64) -> Option<u64>) -> i64 {
    if size != 8 { return -38; }
    if input != 0 && how > 2 { return -22; }
    let old = thread.signal_mask;
    let Some(set) = exchange(input, output, old) else { return -14 };
    if input != 0 {
        thread.signal_mask = match how { 0 => old | set, 1 => old & !set, _ => set };
    }
    0
}

// x86-64 Linux syscall numbers handled inside the guest kernel.
pub const RT_SIGACTION: u64 = 13;
pub const RT_SIGPROCMASK: u64 = 14;
pub(super) const GETPID: u64 = 39;
pub(super) const GETPPID: u64 = 110;
pub(super) const GETUID: u64 = 102;
pub(super) const GETGID: u64 = 104;
pub(super) const GETEUID: u64 = 107;
pub(super) const GETEGID: u64 = 108;
pub(super) const GETGROUPS: u64 = 115;
pub(super) const SETRESUID: u64 = 117;
pub(super) const SETRESGID: u64 = 119;
pub(super) const SENDFILE: u64 = 40;
pub(super) const CAPSET: u64 = 126;

// The sole guest identity has no effective, permitted or inheritable
// capabilities. Only a request to clear all three sets can succeed.
pub fn capset(header: u64, data: u64, tid: u64, read: impl Fn(u64) -> Option<u64>) -> i64 {
    const VERSION_3: u32 = 0x2008_0522;
    if header == 0 || data == 0 { return -14; }
    let Some(h) = read(header) else { return -14; };
    if h as u32 != VERSION_3 { return -22; }
    if h >> 32 != 0 && h >> 32 != tid { return -1; }
    // Two sets of three u32 fields in the v3 ABI.
    for offset in [0, 8, 16] {
        match data.checked_add(offset).and_then(&read) {
            Some(0) => {}
            Some(_) => return -1,
            None => return -14,
        }
    }
    0
}

#[test]
fn capset_only_clears_the_callers_empty_sets() {
    let clear = |addr| match addr { 8 => Some(0x2008_0522), 16 | 24 | 32 => Some(0), _ => None };
    assert!(handles_syscall(126));
    assert_eq!(capset(8, 16, 7, clear), 0);
    assert_eq!(capset(8, 24, 7, clear), -14);
    assert_eq!(capset(16, 24, 7, clear), -22);
    assert_eq!(capset(8, 16, 7, |_| Some((8 << 32) | 0x2008_0522)), -1);
    for offset in [16, 24, 32] {
        assert_eq!(capset(8, 16, 7, |a| if a == offset { Some(1) } else { clear(a) }), -1);
    }
}

pub(super) const PRCTL: u64 = 157;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
const PR_GET_NO_NEW_PRIVS: u64 = 39;

// All images start with the same unprivileged identity. The loader never
// applies set-ID bits or file capabilities, including across fork and exec.
pub fn prctl(option: u64, value: u64, third: u64, fourth: u64, fifth: u64) -> i64 {
    match (option, value, third, fourth, fifth) {
        (PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) => 0,
        (PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) => 1,
        (PR_SET_NO_NEW_PRIVS | PR_GET_NO_NEW_PRIVS, ..) => -22,
        _ => -38,
    }
}

#[test]
fn no_new_privileges_is_permanent() {
    assert!(handles_syscall(PRCTL));
    assert_eq!(prctl(39, 0, 0, 0, 0), 1);
    assert_eq!(prctl(38, 1, 0, 0, 0), 0);
    assert_eq!(prctl(38, 0, 0, 0, 0), -22);
    assert_eq!(prctl(38, 1, 0, 0, 1), -22);
    assert_eq!(prctl(39, 0, 1, 0, 0), -22);
    assert_eq!(prctl(39, 0, 0, 0, 0), 1);
    assert_eq!(prctl(u64::MAX, 0, 0, 0, 0), -38);
}

pub(super) const GETTID: u64 = 186;
pub(super) const SET_TID_ADDRESS: u64 = 218;

// Both the freestanding guest kernel and monitor compile this inventory. The monitor
// checks each number against the rest of the ABI during const evaluation.
macro_rules! local_calls {
    ($($handler:ident => [$($nr:ident),+]),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum LocalCall { $($handler),+ }

        pub const LOCAL_NUMBERS: &[u64] = &[$($($nr,)+)+];

        #[deny(unreachable_patterns)]
        pub fn local_call(nr: u64) -> Option<LocalCall> {
            match nr {
                $($($nr)|+ => Some(LocalCall::$handler),)+
                _ => None,
            }
        }
    };
}

const UNAME: u64 = 63;
pub const UTS_BYTES: usize = 6 * 65;

// Linux new_utsname has six NUL-padded fields. Build once at compile time.
pub const UTS: [u8; UTS_BYTES] = {
    let fields: [&[u8]; 6] = [b"Linux", b"toy", b"5.10.0", b"toy ABI", b"x86_64", b""];
    let mut bytes = [0; UTS_BYTES];
    let mut i = 0;
    while i < fields.len() {
        assert!(fields[i].len() < 65);
        let mut j = 0;
        while j < fields[i].len() {
            bytes[i * 65 + j] = fields[i][j];
            j += 1;
        }
        i += 1;
    }
    bytes
};

const GETRESUID: u64 = 118;
const GETRESGID: u64 = 120;

// Real, effective and saved IDs are identical. Preserve Linux's ordered
// stores, including partial results if a later pointer faults.
pub fn copy_identity(outputs: [u64; 3], mut copy: impl FnMut(u64, &[u8]) -> bool) -> i64 {
    let id = core::hint::black_box(USER_ID.to_ne_bytes());
    for dst in outputs {
        if !copy(dst, &id) { return -14; }
    }
    0
}

local_calls! {
    SavedIdentity => [GETRESUID, GETRESGID],
    Uname => [UNAME],
    Identity => [GETPID, GETPPID, GETTID, SET_TID_ADDRESS, GETUID, GETGID,
        GETEUID, GETEGID, GETGROUPS, SETRESUID, SETRESGID],
    Sendfile => [SENDFILE],
    Capset => [CAPSET],
    Prctl => [PRCTL],
    SignalMask => [RT_SIGPROCMASK],
    TimeOfDay => [GETTIMEOFDAY],
    Time => [TIME],
    Times => [TIMES],
    Clock => [CLOCK_GETTIME, CLOCK_GETRES],
}

#[test]
fn local_dispatch_matches_monitor_routing() {
    for nr in (0..=512).chain([1 << 32, u64::MAX]) {
        assert_eq!(local_call(nr).is_some(), handles_syscall(nr), "syscall {nr}");
    }
}

use toy_abi::unprivileged_identity;
pub use unprivileged_identity::USER_ID;
#[cfg(test)]
fn handles_syscall(nr: u64) -> bool {
    syscall_table::route(nr) == syscall_table::SyscallRoute::GuestKernel
}

pub fn process_identity(arg: u64, effective: u32, saved: u32, nr: u64, thread: &mut ThreadContext) -> i64 {
    match nr {
        GETPID => i64::from(thread.pid),
        GETPPID => i64::from(thread.parent_pid),
        GETTID => thread.tid as i64,
        SET_TID_ADDRESS => {
            thread.clear_tid = arg;
            thread.tid as i64
        }
        GETUID | GETGID | GETEUID | GETEGID => i64::from(USER_ID),
        // The guest has a primary GID and an empty supplementary group list.
        GETGROUPS if (arg as i32) < 0 => -22,
        GETGROUPS => 0,
        SETRESUID | SETRESGID if [arg as u32, effective, saved].iter().all(|&id| matches!(id, USER_ID | u32::MAX)) => 0,
        SETRESUID | SETRESGID => -1, // EPERM
        _ => -38,
    }
}

#[cfg(test)]
#[test]
fn supplementary_groups_are_empty_for_both_query_and_copy() {
    let mut thread = ThreadContext::default();
    assert!(handles_syscall(115));
    for (size, expected) in [(0, 0), (1, 0), (u64::MAX, -22)] {
        assert_eq!(process_identity(size, 0, 0, 115, &mut thread), expected);
    }
}

#[cfg(test)]
#[test]
fn changing_credentials_preserves_the_only_guest_identity() {
    for nr in [117, 119] {
        for ([real, effective, saved], expected) in [
            ([u32::MAX, USER_ID, u32::MAX], 0),
            ([USER_ID; 3], 0),
            ([0, USER_ID, USER_ID], -1),
            ([USER_ID, 0, USER_ID], -1),
            ([USER_ID, USER_ID, 0], -1),
        ] {
            assert!(handles_syscall(nr));
            assert_eq!(process_identity(u64::from(real), effective, saved, nr, &mut ThreadContext { tid: 1, ..ThreadContext::default() }), expected);
        }
    }
}

#[cfg(test)]
#[test]
fn sibling_threads_report_their_own_tid_and_the_same_pid() {
    for tid in [1, 2, 37] {
        let mut thread = ThreadContext { tid, pid: 7, parent_pid: 1, ..ThreadContext::default() };
        assert!(handles_syscall(218));
        assert_eq!(process_identity(0x123456789, 0, 0, 218, &mut thread), tid as i64);
        assert_eq!(thread.clear_tid, 0x123456789);
        assert!(handles_syscall(186));
        assert_eq!(process_identity(0, 0, 0, 186, &mut thread), tid as i64);
        assert_eq!(process_identity(0, 0, 0, GETPID, &mut thread), 7);
        assert_eq!(process_identity(0, 0, 0, GETPPID, &mut thread), 1);
    }
}


#[test]
fn signal_mask_updates_are_local_to_the_calling_thread() {
    let mut thread = ThreadContext { signal_mask: 3, ..Default::default() };
    for (how, result, mask) in [(0, 0, 7), (1, 0, 1), (2, 0, 6), (3, -22, 6)] {
        assert_eq!(signal_mask(how, 1, 2, 8, &mut thread, |_, _, _| Some(6)), result);
        assert_eq!(thread.signal_mask, mask);
    }
    assert_eq!(signal_mask(2, 1, 2, 8, &mut thread, |_, _, _| None), -14);
    assert_eq!(thread.signal_mask, 6);
    assert_eq!(signal_mask(99, 0, 2, 8, &mut thread, |_, _, old| Some(old)), 0);
}

// Linux timespec/timeval fields are signed. Round partial ticks upward so
// the service and the thread scheduler cannot expire a request early.
pub fn timeout_ms(seconds: u64, fraction: u64, units: u64) -> Option<u64> {
    if !matches!(units, 1_000_000 | 1_000_000_000)
        || seconds > i64::MAX as u64 || fraction >= units { return None; }
    Some(seconds.saturating_mul(1000).saturating_add(fraction.div_ceil(units / 1000)))
}

// CLOCK_REALTIME and CLOCK_MONOTONIC support relative and absolute sleeps.
// A missing clock sample is distinct from an already expired deadline.
pub fn sleep_deadline(clock: u64, flags: u64, time: impl FnOnce() -> Result<(u64, u64), i32>,
    millis: impl FnOnce(u64) -> Option<u64>) -> Option<Result<Option<u64>, i64>> {
    if clock > 1 || flags > 1 { return Some(Err(-22)); }
    let (sec, ns) = match time() {
        Ok(pair) => pair,
        Err(errno) => return Some(Err(-i64::from(errno))),
    };
    timer_deadline(clock, flags == 0, sec, ns, millis)
}

// Both nanosleep and futex use the same millisecond clock. Zero is already
// expired on either clock, even when the wall clock is not published yet.
fn timer_deadline(clock: u64, relative: bool, sec: u64, ns: u64,
    millis: impl FnOnce(u64) -> Option<u64>) -> Option<Result<Option<u64>, i64>> {
    let Some(duration) = timeout_ms(sec, ns, 1_000_000_000) else { return Some(Err(-22)) };
    if duration == 0 { return Some(Ok(None)); }
    let now = millis(clock)?;
    let end = if relative { now.saturating_add(duration) } else { duration };
    Some(Ok((end > now).then_some(end)))
}

#[test]
fn sleep_deadlines_sample_once_after_validating_inputs() {
    assert_eq!(sleep_deadline(2, 0, || panic!(), |_| panic!()), Some(Err(-22)));
    assert_eq!(sleep_deadline(1, 2, || panic!(), |_| panic!()), Some(Err(-22)));
    assert_eq!(sleep_deadline(1, 0, || Err(14), |_| panic!()), Some(Err(-14)));
    assert_eq!(sleep_deadline(0, 0, || Ok((0, 1_000_000_000)), |_| panic!()), Some(Err(-22)));
    for flags in [0, 1] {
        assert_eq!(sleep_deadline(0, flags, || Ok((0, 0)), |_| panic!()), Some(Ok(None)));
    }
    let time = || Ok((0, 1));
    assert_eq!(sleep_deadline(1, 0, time, |_| None), None);
    assert_eq!(sleep_deadline(1, 0, time, |id| Some(10 + id)), Some(Ok(Some(12))));
    assert_eq!(sleep_deadline(0, 1, time, |_| Some(1)), Some(Ok(None)));
    assert_eq!(sleep_deadline(0, 1, time, |_| Some(0)), Some(Ok(Some(1))));
}

#[test]
fn signed_timeouts_round_up_and_saturate() {
    for units in [1_000_000, 1_000_000_000] {
        assert_eq!(timeout_ms(0, 0, units), Some(0));
        assert_eq!(timeout_ms(1, 1, units), Some(1001));
        assert_eq!(timeout_ms(1, units - 1, units), Some(2000));
        assert_eq!(timeout_ms(0, units, units), None);
        assert_eq!(timeout_ms(u64::MAX, 0, units), None);
        assert_eq!(timeout_ms(i64::MAX as u64, 0, units), Some(u64::MAX));
    }
}

// The caller serializes the disposition table. RegionSnapshot the input before
// overwriting an aliased output, and commit only after both copies succeed.
pub fn exchange_action(input: usize, output: usize, offset: usize,
    read: impl FnOnce(usize, &mut [u8]) -> bool,
    write: impl FnOnce(usize, &[u8]) -> bool,
    load: impl FnOnce(usize, &mut SignalAction) -> bool,
    store: impl FnOnce(usize, &SignalAction) -> bool,
) -> Option<()> {
    let mut old = SignalAction::default();
    if offset % old.len() != 0 || offset >= size_of::<SignalDispositions>() { return None; }
    let action_address = SIGNAL_ACTIONS + offset;
    if output != 0 && !load(action_address, &mut old) { return None; }
    let new = exchange_user(input, output, old, read, write)?;
    (input == 0 || store(action_address, &new)).then_some(())
}

#[test]
fn signal_exchange_rejects_invalid_entries_and_never_commits_on_copy_fault() {
    for offset in (0..=size_of::<SignalDispositions>()).chain([usize::MAX]) {
        let valid = offset < size_of::<SignalDispositions>() && offset % size_of::<SignalAction>() == 0;
        let mut loaded = false;
        assert_eq!(exchange_action(1, 2, offset, |_, _| true, |_, _| false,
            |action_address, _| { assert_eq!(action_address, SIGNAL_ACTIONS + offset); loaded = true; true },
            |_, _| panic!()), None);
        assert_eq!(loaded, valid);
    }
}

// Copy input before returning the previous value, including overlapping buffers.
// The caller stabilizes translations and serializes updates to the private record.
pub fn exchange_user<const N: usize>(
    input: usize, output: usize, old: [u8; N],
    read: impl FnOnce(usize, &mut [u8]) -> bool,
    write: impl FnOnce(usize, &[u8]) -> bool,
) -> Option<[u8; N]> {
    let mut new = [0; N];
    if input != 0 && !read(input, &mut new) { return None; }
    if output != 0 && !write(output, &old) { return None; }
    Some(new)
}

#[test]
fn exchange_snapshots_alias_and_skips_output_on_fault() {
    let buf = core::cell::Cell::new([7; 32]);
    let result = exchange_user(1, 1, [9; 32],
        |_, dst| { dst.copy_from_slice(&buf.get()); true },
        |_, src| { buf.set(src.try_into().unwrap()); true });
    assert_eq!(result, Some([7; 32]));
    assert_eq!(buf.get(), [9; 32]);
    assert_eq!(exchange_user(1, 2, [0; 8], |_, _| false, |_, _| panic!()), None);
    assert_eq!(exchange_user(0, 2, [0; 8], |_, _| panic!(), |_, _| false), None);
}

// One checked snapshot, even when the two words span separate pages.
pub fn read_time_pair(ptr: usize, copy: impl FnOnce(usize, &mut [u8]) -> Result<(), i32>)
    -> Result<(u64, u64), i32> {
    let mut time = [0; 16];
    copy(ptr, &mut time)?;
    let words = time.as_chunks::<8>().0;
    Ok((u64::from_ne_bytes(words[0]), u64::from_ne_bytes(words[1])))
}

pub fn futex_request([addr, flags, value, timeout, _, mask]: [u64; 6],
    readable: impl FnOnce(usize, usize) -> bool,
    copy: impl Fn(usize, &mut [u8]) -> Result<(), i32>,
    millis: impl FnOnce(u64) -> Option<u64>) -> Option<Result<FutexRequest, i64>> {
    let addr = addr as usize;
    if addr % 4 != 0 || !readable(addr, 4) { return Some(Err(-14)); }
    let word = || {
        let mut bytes = [0; 4];
        copy(addr, &mut bytes).ok()?;
        Some(u32::from_ne_bytes(bytes))
    };
    let time = || {
        if timeout == 0 { return Ok(None); }
        read_time_pair(timeout as usize, &copy).map(Some).map_err(|e| -i64::from(e))
    };
    futex(flags, value as u32, mask as u32, word, time, millis)
}

#[test]
fn futex_copy_faults_never_register_a_wait() {
    let args = [4096, 128, 0, 8192, 0, 0];
    for bad in [4096, 8192] {
        assert_eq!(futex_request(args, |_, _| true, |addr, _| {
            if addr == bad { Err(14) } else { Ok(()) }
        }, |_| panic!()), Some(Err(-14)));
    }
    assert_eq!(futex_request([4096, 129, 1, 8192, 0, 0], |_, _| true,
        |_, _| panic!(), |_| panic!()), Some(Ok(FutexRequest::Wake { count: 1, bits: u32::MAX })));
}

pub mod futex_queue;

// Decode while the caller holds the wait queue lock. Never touch a timeout
// for a wake, or for a wait whose expected value already mismatches.
#[derive(Debug, PartialEq)]
pub enum FutexRequest {
    Wake { count: u32, bits: u32 },
    Wait { bits: u32, deadline: Option<(u64, u64)> },
}

const FUTEX_REALTIME: u64 = 256;
pub fn futex_op(flags: u64) -> u64 {
    const PRIVATE: u64 = 128;
    flags & !(PRIVATE | FUTEX_REALTIME)
}

pub fn futex_wake(flags: u64) -> bool { matches!(futex_op(flags), 1 | 10) }

pub fn futex(flags: u64, value: u32, mask: u32, word: impl FnOnce() -> Option<u32>,
    timeout: impl FnOnce() -> Result<Option<(u64, u64)>, i64>,
    millis: impl FnOnce(u64) -> Option<u64>) -> Option<Result<FutexRequest, i64>> {
    let op = futex_op(flags);
    let bits = if matches!(op, 9 | 10) { mask } else { u32::MAX };
    if bits == 0 { return Some(Err(-22)); }
    match op {
        _ if futex_wake(flags) => Some(Ok(FutexRequest::Wake { count: value, bits })),
        0 | 9 => {
            let Some(actual) = word() else { return Some(Err(-14)); };
            if actual != value { return Some(Err(-11)); }
            let deadline = match timeout() {
                Err(errno) => return Some(Err(errno)),
                Ok(None) => None,
                Ok(Some((sec, ns))) => {
                    let clock = u64::from(flags & FUTEX_REALTIME == 0);
                    // WAIT is relative, WAIT_BITSET is absolute.
                    let deadline = match timer_deadline(clock, op == 0, sec, ns, millis)? {
                        Err(errno) => return Some(Err(errno)),
                        Ok(None) => return Some(Err(-110)),
                        Ok(Some(end)) => end,
                    };
                    Some((clock, deadline))
                }
            };
            Some(Ok(FutexRequest::Wait { bits, deadline }))
        }
        _ => Some(Err(-38)),
    }
}

#[test]
fn futex_reads_only_required_arguments_and_samples_relative_time_once() {
    assert_eq!(futex(129, 2, 0, || panic!(), || panic!(), |_| panic!()),
        Some(Ok(FutexRequest::Wake { count: 2, bits: u32::MAX })));
    assert_eq!(futex(9, 0, 0, || panic!(), || panic!(), |_| panic!()), Some(Err(-22)));
    assert_eq!(futex(0, 1, 0, || Some(2), || panic!(), |_| panic!()), Some(Err(-11)));
    let time = || Ok(Some((1, 0)));
    assert_eq!(futex(9 | 256, 1, 7, || Some(1), time, |clock| { assert_eq!(clock, 0); Some(999) }),
        Some(Ok(FutexRequest::Wait { bits: 7, deadline: Some((0, 1000)) })));
    assert_eq!(futex(128, 1, 0, || Some(1), time, |_| Some(50)),
        Some(Ok(FutexRequest::Wait { bits: u32::MAX, deadline: Some((1, 1050)) })));
    assert_eq!(futex(0, 1, 0, || Some(1), time, |_| None), None);
}


#[test]
fn expired_waits_never_join_the_wake_queue() {
    for op in [0, 128, 9, 9 | 256] {
        assert_eq!(futex(op, 1, 1, || Some(1), || Ok(Some((0, 0))), |_| panic!()), Some(Err(-110)));
        assert_eq!(futex(op, 1, 1, || Some(2), || panic!(), |_| panic!()), Some(Err(-11)));
    }
    for now in [1000, 1001] {
        assert_eq!(futex(9, 1, 1, || Some(1), || Ok(Some((1, 0))), |clock| {
            assert_eq!(clock, 1);
            Some(now)
        }), Some(Err(-110)));
    }
}

pub mod syscall_table;
pub mod iovecs;

pub mod socket_control_messages;

// Both poll and epoll_wait take a signed millisecond timeout.
pub fn poll_deadline(timeout: i32, now: impl FnOnce() -> u64) -> u64 {
    if timeout < 0 { u64::MAX } else { now().saturating_add(timeout as u64) }
}

#[test]
fn poll_deadlines_preserve_infinite_immediate_and_saturated_waits() {
    for timeout in [-1, i32::MIN] {
        assert_eq!(poll_deadline(timeout, || unreachable!()), u64::MAX);
    }
    assert_eq!(poll_deadline(0, || 9), 9);
    assert_eq!(poll_deadline(15, || 9), 24);
    assert_eq!(poll_deadline(15, || u64::MAX - 1), u64::MAX);
}

// One byte per bucket after the session leader in supervisor-only RAM.
pub const FUTEX_HINTS: usize = SIGNAL_ACTIONS + size_of::<SignalDispositions>() + 8;
const _: () = assert!(FUTEX_HINTS + futex_queue::BUCKETS <= SIGNAL_ACTIONS + 4096);

// This low ELF window never includes supervisor stacks, IPC or MMIO.
// Absent and read-only pages fault under CR0.WP during copy-out.
pub const COPY_START: usize = if PROCESS_MEMORY_MIB >= 512 { SIGNAL_ACTIONS + 4096 } else { 0x100000 };
pub const COPY_END: usize = 0x11d000;
pub fn low_buffer(addr: usize, len: usize) -> bool {
    addr >= COPY_START && addr.checked_add(len).is_some_and(|end| end <= COPY_END)
}

// The linker emits offsets for REP store, REP load and their recovery
// path at the tail of the trusted image. Only the user operand may fault.
pub fn copy_fixup(image: &[u8], rip: usize, fault: usize, dst: usize, src: usize) -> Option<usize> {
    let [.., a, b, c, d, e, f] = image else { return None };
    let offset = |lo: &u8, hi: &u8| usize::from(u16::from_le_bytes([*lo, *hi]));
    let (store, load, recovery) = (offset(a, b), offset(c, d), offset(e, f));
    if store == load || store >= 4096 || load >= 4096 || recovery >= 4096 { return None; }
    let site = rip.checked_sub(GUEST_KERNEL_ENTRY)?;
    let user = if site == store { dst } else if site == load { src } else { return None };
    if fault != user || !low_buffer(user, 1) { return None; }
    GUEST_KERNEL_ENTRY.checked_add(recovery)
}

#[test]
fn copy_fault_requires_exact_instruction_and_user_operand() {
    for malformed in [&[0; 5][..], &[0; 6], &[17, 1, 33, 1, 0, 16]] {
        assert_eq!(copy_fixup(malformed, GUEST_KERNEL_ENTRY + 273, COPY_START, COPY_START, 0), None);
    }
    let image = [0, 0, 17, 1, 33, 1, 49, 1];
    for (site, input) in [(273, false), (289, true)] {
        let fix = |off, fault, user| {
            let (dst, src) = if input { (COPY_START + 1, user) } else { (user, COPY_START + 1) };
            copy_fixup(&image, GUEST_KERNEL_ENTRY + off, fault, dst, src)
        };
        for addr in [0, COPY_START - 1, COPY_END, usize::MAX] {
            assert_eq!(fix(site, addr, addr), None);
        }
        assert_eq!(fix(site + 1, COPY_START, COPY_START), None);
        assert_eq!(fix(site, COPY_START + 1, COPY_START), None);
        assert_eq!(fix(site, COPY_START, COPY_START),
            (COPY_START < COPY_END).then_some(GUEST_KERNEL_ENTRY + 305));
    }
    assert!(!low_buffer(COPY_END - 1, 2));
}
