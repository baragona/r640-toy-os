// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// The syscall guest kernel and the socket service use one unprivileged identity.
// IDs are ABI placeholders. Containers isolate files through image and mount grants.
pub const USER_ID: u32 = 65534;
