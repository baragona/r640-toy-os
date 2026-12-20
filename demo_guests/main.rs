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

#[cfg(role = "app")]
mod udp_ping;
#[cfg(role = "responder")]
mod http_service;

use shared_memory_mappings;
include!("../guest_build/guest_entry.rs");
#[cfg(role = "app")]
use udp_ping::run;
#[cfg(role = "responder")]
use http_service::run;

#[cfg(all(role = "app", feature = "fault-probe"))]
// SAFETY: Only the diagnostic probe intentionally faults at CPL3.
#[allow(unsafe_code)]
fn fault_probe() -> ! {
    // SAFETY: CPL3 HLT deliberately faults. UD2 prevents a fallthrough.
    unsafe { core::arch::asm!("hlt", "ud2", options(noreturn, nostack)) }
}
