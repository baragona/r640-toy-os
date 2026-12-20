#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Build-time CPU topology: number of monitor CPUs (SMP_CORES) and a const parser for numeric build settings.
// Number of logical processors reserved for the monitor.
use crate::launch_config::LAUNCH;
pub const CPU_COUNT: usize = settings(LAUNCH.smp_cores, [5])[0] as usize;
const _: () = assert!(CPU_COUNT > 0 && CPU_COUNT <= 32);
pub const fn settings<const N: usize>(text: Option<&str>, default: [u32; N]) -> [u32; N] {
    let Some(text) = text else {
        return default;
    };
    if text.is_empty() {
        return default;
    }
    let bytes = text.as_bytes();
    let mut result = [0u32; N];
    let (mut i, mut value_index, mut digits) = (0, 0, false);
    while i < bytes.len() {
        let b = bytes[i];
        if b == b',' {
            assert!(digits && value_index + 1 < N);
            value_index += 1;
            digits = false;
        } else {
            assert!(b.is_ascii_digit());
            let Some(n) = result[value_index].checked_mul(10) else {
                panic!("scheduling value too large");
            };
            let Some(n) = n.checked_add((b - b'0') as u32) else {
                panic!("scheduling value too large");
            };
            result[value_index] = n;
            digits = true;
        }
        i += 1;
    }
    assert!(digits && value_index + 1 == N);
    result
}
