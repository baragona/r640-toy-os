// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Clock IDs the guest kernel/vDSO serve locally and their reported resolution.

// Linux clock IDs for realtime, monotonic, thread CPU, raw and coarse monotonic.
pub const SUPPORTED: u32 = (1 << 0) | (1 << 1) | (1 << 3) | (1 << 4) | (1 << 6);
pub const NANOS: u64 = 1_000_000;
