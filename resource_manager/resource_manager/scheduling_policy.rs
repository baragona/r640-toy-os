#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Scheduling policy: build-time CPU masks, vCPU counts and time quanta for each VM slot, checked at compile time.
use toy_abi::guest_layout::LAUNCH;
use toy_abi::topology::{settings, CPU_CAPACITY};
const ALL: u32 = u32::MAX >> 32usize.saturating_sub(CPU_CAPACITY);
const fn is_subset(mask: u32, allowed: u32) -> bool { mask != 0 && mask & !allowed == 0 }
pub(crate) const MASKS: [u32; 5] = settings(LAUNCH.vm_cpu_masks, [ALL, ALL, 1, ALL, ALL]);
// Requests apply to advertised capacity; the monitor enforces each grant's bound.
pub(crate) const VCPUS: [u32; 5] = settings(LAUNCH.vm_vcpus, [u32::MAX; 5]);
pub(crate) const QUANTA: [u32; 5] = settings(LAUNCH.vm_quanta, [64000; 5]);
const _: () = {
    let mut i = 0;
    while i < 5 {
        assert!(is_subset(MASKS[i], ALL) && QUANTA[i] > 0);
        i += 1;
    }
    // The packaged Linux service needs the service, NIC and main workload.
    assert!(VCPUS[1] > 0 && VCPUS[2] > 0 && VCPUS[4] > 0);
    assert!(MASKS[2] == 1); // NIC MMIO handle belongs to the boot cpu_index.
};

// A missing override inherits the grant actually selected by the manager.
pub(crate) const fn fork_vm_masks<const N: usize>() -> Option<[u32; N]> {
    let Some(text) = LAUNCH.fork_vm_cpu_masks else { return None; };
    if text.is_empty() { return None; }
    let masks = settings(Some(text), [0; N]);
    let mut i = 0;
    while i < N {
        assert!(is_subset(masks[i], ALL));
        i += 1;
    }
    Some(masks)
}
