// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// The syscall shim and the socket service use one unprivileged identity.
pub const USER_ID: u32 = 65534;
