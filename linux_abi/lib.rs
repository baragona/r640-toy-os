// SPDX-License-Identifier: GPL-2.0-only
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
use toy_abi::guest_layout::LAUNCH;
pub mod clock_resolution;
pub mod shim_local_syscalls;
pub mod guest_page_tables;
