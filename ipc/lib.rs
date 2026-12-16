// SPDX-License-Identifier: GPL-2.0-only
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
pub mod guest_memory_layout;
pub mod service_request_encoding;
pub mod vcpu_doorbells;
