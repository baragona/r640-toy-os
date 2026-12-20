// SPDX-License-Identifier: GPL-2.0-only
#![cfg_attr(not(test), deny(
    clippy::let_underscore_must_use,
    clippy::large_stack_arrays,
    clippy::fn_to_numeric_cast_any,
    trivial_casts,
    missing_debug_implementations,
))]
#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

mod file_storage;
mod descriptor_layout;
mod open_descriptions;
mod open_files;
mod file_storage_mappings;
mod event_loop_descriptors;
mod sockets;
mod stream_bridge;
mod tcp;
mod network_and_file_service;
mod ethernet_ipv4_udp;
mod ipv4_route_config;

use shared_memory_mappings;
include!("../../guest_build/guest_entry.rs");
use network_and_file_service::run;
