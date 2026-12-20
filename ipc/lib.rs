// SPDX-License-Identifier: GPL-2.0-only
#![cfg_attr(not(test), deny(
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::large_stack_arrays,
    clippy::cast_sign_loss,
    clippy::fn_to_numeric_cast_any,
    trivial_casts,
    elided_lifetimes_in_paths,
    unreachable_pub,
))]
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
pub mod byte_ring;
#[cfg(not(loom))]
pub mod pipe_queue;
pub mod reply_wait;
pub mod shared_region;
#[cfg(not(loom))]
pub mod guest_memory_layout;
#[cfg(not(loom))]
pub mod service_request_encoding;
pub mod vcpu_doorbells;
