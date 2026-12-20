// SPDX-License-Identifier: GPL-2.0-only
// Build-host helper: prints the monitor's guest memory layout constants so build_guests.sh can pass them to the guest linker.
#![allow(dead_code)]
use toy_abi::guest_layout as guest_memory_layout;

fn main() {
    println!(
        "{} {} {} {} {} {} {} {} {} {} {} {}",
        guest_memory_layout::BASE,
        guest_memory_layout::SOCKET_ENDPOINTS,
        guest_memory_layout::TEST_REPORT,
        guest_memory_layout::LARGE_SERVICE_STACK as u8,
        guest_memory_layout::SERVICE_LIBRARY_BASE,
        guest_memory_layout::DMA_BASE,
        guest_memory_layout::SERVICE_PRIVATE_BYTES,
        guest_memory_layout::LAUNCH.linux_diagnostic as u8,
        guest_memory_layout::MAX_TMPFS_MIB,
        guest_memory_layout::TMPFS_BYTES_PER_MIB,
        guest_memory_layout::SERVICE_STACK_BYTES,
        guest_memory_layout::RUNTIME_EXTRA_PAIRS,
    );
}
