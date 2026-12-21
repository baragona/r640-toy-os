// SPDX-License-Identifier: GPL-2.0-only
// SAFETY: The monitor reads the timestamp counter at CPL0 on x86-64.
#![allow(unsafe_code)]
// Host time source: reads the TSC, calibrates ticks per millisecond, and converts to monotonic and wall-clock time for guests.
// Only the monitor reads the hardware time-stamp counter.
pub(crate) fn read() -> u64 {
    // SAFETY: RDTSC is available on the target x86-64 host and runs at CPL0.
    unsafe { core::arch::x86_64::_rdtsc() }
}

use crate::guest_memory_layout::LAUNCH;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
static BASE: AtomicU64 = AtomicU64::new(0);
static PER_MS: AtomicU64 = AtomicU64::new(0);
static UNIX_SECONDS: AtomicU64 = AtomicU64::new(0);

pub(crate) fn ticks_for_us(us: u64) -> u64 {
    PER_MS.load(Relaxed).saturating_mul(us) / 1000
}

pub(crate) fn initialize(start: u64, end: u64, boot_unix_seconds: Option<u64>) {
    BASE.store(start, Relaxed);
    UNIX_SECONDS.store(boot_unix_seconds.unwrap_or(0), Relaxed);
    PER_MS.store(end.saturating_sub(start) / 20, Relaxed);
}

pub(crate) fn clock(id: u64) -> Option<(u64, u64)> {
    // Scale elapsed guest time only. Hardware waits, CPU accounting and
    // scheduler quanta still use the calibrated host counter.
    let host_ms = read()
        .saturating_sub(BASE.load(Relaxed))
        .checked_div(PER_MS.load(Relaxed))?;
    let ms = host_ms / core::num::NonZeroU64::from(LAUNCH.diagnostic_clock_divisor);
    let base = match id {
        0 if UNIX_SECONDS.load(Relaxed) != 0 => UNIX_SECONDS.load(Relaxed),
        1 | 6 => 0,
        _ => return None,
    };
    Some((base + ms / 1000, (ms % 1000) * 1_000_000))
}

pub(crate) fn unix_seconds(t: &uefi_raw::time::Time) -> Option<u64> {
    // The lab RTC uses UTC. Decline other firmware time zones.
    if !matches!(t.time_zone, 0 | 2047)
        || !(1970..=9999).contains(&t.year)
        || !(1..=12).contains(&t.month)
        || t.hour > 23
        || t.minute > 59
        || t.second > 59
    {
        return None;
    }
    let leap = |y: u16| y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let mut days: u64 = (1970..t.year)
        .map(|y| if leap(y) { 366 } else { 365 })
        .sum();
    let lengths = [
        31,
        28 + u8::from(leap(t.year)),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let month = usize::from(t.month - 1);
    if !(1..=lengths[month]).contains(&t.day) {
        return None;
    }
    days += lengths[..month].iter().copied().map(u64::from).sum::<u64>() + u64::from(t.day - 1);
    Some(days * 86400 + u64::from(t.hour) * 3600 + u64::from(t.minute) * 60 + u64::from(t.second))
}
