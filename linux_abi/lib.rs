// SPDX-License-Identifier: GPL-2.0-only
#![cfg_attr(not(test), deny(
    clippy::panic,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::let_underscore_must_use,
    clippy::large_stack_arrays,
    clippy::fn_to_numeric_cast_any,
    trivial_casts,
    elided_lifetimes_in_paths,
    unreachable_pub,
))]
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
use toy_abi::guest_layout::LAUNCH;
pub mod clock_resolution;
pub mod guest_kernel_local_syscalls;
pub mod guest_page_tables;
use toy_abi::launch_packet_limits;
pub mod initial_user_stack;
pub mod argv_environment_staging;
