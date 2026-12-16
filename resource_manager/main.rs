// SPDX-License-Identifier: GPL-2.0-only
#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

mod resource_manager;

#[path = "../guest_build/shared_memory_mappings.rs"]
mod shared_memory_mappings;
include!("../guest_build/guest_entry.rs");
use resource_manager::run;
