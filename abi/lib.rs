// SPDX-License-Identifier: GPL-2.0-only
#![no_std]
#![forbid(unsafe_code)]
// Wire constants shared by the monitor and freestanding guests.
// Standalone rustc builds include the corresponding source modules directly.
pub mod launch_packet_limits;
pub mod nic_driver_calls;
pub mod resource_manager_calls;
pub mod service_request_numbers;
pub mod unprivileged_identity;
pub mod guest_layout;
pub mod topology;
