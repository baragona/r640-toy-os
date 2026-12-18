// SPDX-License-Identifier: GPL-2.0-only
#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(role = "app")]
mod udp_ping;
#[cfg(role = "responder")]
mod http_service;

#[path = "../guest_build/shared_memory_mappings.rs"]
mod shared_memory_mappings;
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
