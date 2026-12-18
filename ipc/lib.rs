// SPDX-License-Identifier: GPL-2.0-only
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
pub mod byte_ring;
pub mod reply_wait;
pub mod shared_region;
#[cfg(not(loom))]
pub mod guest_memory_layout;
#[cfg(not(loom))]
pub mod service_request_encoding;
pub mod vcpu_doorbells;
