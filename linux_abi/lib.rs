// SPDX-License-Identifier: GPL-2.0-only
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
use toy_abi::guest_layout::LAUNCH;
pub mod clock_resolution;
pub mod guest_kernel_local_syscalls;
pub mod guest_page_tables;
use toy_abi::launch_packet_limits;
pub mod initial_user_stack;
pub mod argv_environment_staging;
