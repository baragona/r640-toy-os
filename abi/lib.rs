// SPDX-License-Identifier: GPL-2.0-only
#![cfg_attr(not(test), deny(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::let_underscore_must_use,
    clippy::large_stack_arrays,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::fn_to_numeric_cast_any,
    trivial_casts,
    elided_lifetimes_in_paths,
    unreachable_pub,
    unused_qualifications,
))]
#![no_std]
#![forbid(unsafe_code)]
// Wire constants shared by the monitor and freestanding guests.
pub mod launch_config;
pub mod launch_packet_limits;
pub mod nic_driver_calls;
pub mod resource_manager_calls;
pub mod service_request_numbers;
pub mod unprivileged_identity;
pub mod guest_layout;
pub mod topology;
pub mod image_directory;
pub mod image_handoff;
