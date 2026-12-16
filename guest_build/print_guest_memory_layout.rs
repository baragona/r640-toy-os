// SPDX-License-Identifier: GPL-2.0-only
// Run on the build host so the guest linker uses the monitor's layout.
#![allow(dead_code)]
#[path = "../ipc/guest_memory_layout.rs"]
mod channel;

fn main() {
    println!(
        "{} {} {} {} {} {} {} {} {}",
        channel::BASE,
        channel::SOCKET_ENDPOINTS,
        channel::TEST_REPORT,
        channel::LARGE_KERNEL_STACK as u8,
        channel::KERNEL_LIBRARY_BASE,
        channel::DMA_BASE,
        channel::MIN_KERNEL_STACK_BYTES,
        channel::KERNEL_INDEX_BASE,
        channel::SERVICE_STACK_BYTES,
    );
}
