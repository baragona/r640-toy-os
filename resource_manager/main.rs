// SPDX-License-Identifier: GPL-2.0-only
#![cfg_attr(not(test), deny(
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
    unused_qualifications,
))]
#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

mod resource_manager;

use shared_memory_mappings;
include!("../guest_build/guest_entry.rs");

// Keep the import snapshot out of the stack used by the layer decoder.
#[allow(unsafe_code)]
fn run() -> ! {
    use core::sync::atomic::{AtomicBool, Ordering};
    use toy_abi::resource_manager_calls::IMPORT_BYTES;
    static TAKEN: AtomicBool = AtomicBool::new(false);
    static mut SNAPSHOT: [u8; IMPORT_BYTES] = [0; IMPORT_BYTES];
    assert!(!TAKEN.swap(true, Ordering::Relaxed));
    let snapshot = core::ptr::addr_of_mut!(SNAPSHOT);
    // SAFETY: Only the first caller can reach this expression. SNAPSHOT is
    // private BSS and this is its sole access for the lifetime of the VM.
    let buffer = unsafe { &mut *snapshot };
    resource_manager::run(buffer)
}
