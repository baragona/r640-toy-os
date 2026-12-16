// SPDX-License-Identifier: GPL-2.0-only
// Run on the build host so the guest linker uses the monitor's layout.
#![allow(dead_code)]
#[path = "../ipc/guest_memory_layout.rs"]
mod guest_memory_layout;

fn main() {
    println!(
        "{} {} {} {} {} {} {} {} {}",
        guest_memory_layout::BASE,
        guest_memory_layout::SOCKET_ENDPOINTS,
        guest_memory_layout::TEST_REPORT,
        guest_memory_layout::LARGE_KERNEL_STACK as u8,
        guest_memory_layout::KERNEL_LIBRARY_BASE,
        guest_memory_layout::DMA_BASE,
        guest_memory_layout::MIN_KERNEL_STACK_BYTES,
        guest_memory_layout::KERNEL_INDEX_BASE,
        guest_memory_layout::SERVICE_STACK_BYTES,
    );
}
