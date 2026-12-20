// SPDX-License-Identifier: GPL-2.0-only
#![cfg_attr(not(test), deny(
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::let_underscore_must_use,
    clippy::large_stack_arrays,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::cast_lossless,
    clippy::fn_to_numeric_cast_any,
    trivial_casts,
    elided_lifetimes_in_paths,
    missing_debug_implementations,
))]
#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

mod dma_descriptors;
mod driver;

use shared_memory_mappings;
include!("../../guest_build/guest_entry.rs");
use driver::run;
