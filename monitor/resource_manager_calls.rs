#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Subleaf is the requested value. The low byte of each leaf selects a
// scheduling capability in the manager's private namespace.
pub const SET_QUANTUM: u32 = 0x4000_7100;
pub const SET_AFFINITY: u32 = 0x4000_7200;
// EAX returns the vCPU limit and EBX the allowed logical-core mask.
pub const CAPACITY: u32 = 0x4000_7400;
pub const WAIT: u32 = 0x4000_7600;
pub const WAIT_SLOT: u32 = 5;
pub const REMAINING_COUNT: u32 = 0x4000_7700;
pub const GRANT: u32 = 0x4000_7800;
pub const REVOKE: u32 = 0x4000_7900;
// The selected scheduling capability identifies the VM. Return the handle of
// its namespace if the caller holds one.
pub const FIND_NAMESPACE: u32 = 0x4000_8f00;
// Select a scheduling handle. EAX and EBX return the signal and retire
// handles for its VM, independently returning u32::MAX for an absent right.
pub const FIND_CONTROL: u32 = 0x4000_9000;
pub const MAP_READ: u32 = 0x4000_7b00;
pub const MAP_WRITE: u32 = 0x4000_7c00;
pub const UNMAP: u32 = 0x4000_7d00;
pub const PAGE_BASE: u32 = 20;
pub const PAGE_SLOTS: usize = 4;
pub const PAGE_WINDOW: usize = 0x1c0000;
pub const SUSPEND: u32 = 0x4000_7e00;
pub const RESUME: u32 = 0x4000_7f00;
pub const CREATE_VCPU: u32 = 0x4000_8000;
pub const EXIT_STATUS: u32 = 0x4000_8100;
pub const BIND_REPLY: u32 = 0x4000_8500;
// ECX selects the logical mailbox. EAX is its handle, EBX the bound reply
// handle. A missing right is reported as u32::MAX.
pub const FIND_MAILBOX: u32 = 0x4000_8e00;
pub const UNBIND_REPLY: u32 = 0x4000_8600;
pub const CREATE_VM: u32 = 0x4000_8700;
pub const ASSIGN_DEVICE: u32 = 0x4000_8800;
// Return the live device assignment handle for the selected namespace.
pub const FIND_DEVICE: u32 = 0x4000_8d00;

// CREATE_VM packs the scheduling handle, workload argument and initial wait
// bit into ECX. Bits 24..30 are reserved and must be zero.
pub const CREATE_PARKED: u32 = 1 << 31;
pub const fn create_operand(handle: u8, argument: u16, parked: bool) -> u32 {
    handle as u32 | ((argument as u32) << 8) | if parked { CREATE_PARKED } else { 0 }
}

// Maximum ordinary heap growth after loading the ELF and its interpreter, in 4 KiB pages.
pub const SET_HEAP_PAGES: u32 = 0x4000_8900;

pub const ASSIGN_MEMORY: u32 = 0x4000_8a00;
// Return a currently available memory-bank handle in the manager namespace.
pub const FREE_MEMORY_BANK: u32 = 0x4000_8c00;
pub const CANCEL_MEMORY: u32 = 0x4000_8b00;

// Worker schedule handles occupy a separate range from the five original namespaces.
// Three children plus 32 peer threads use reply handles through 161.
// The extra loopback process needs four more mailbox reply handles.
pub const WORKER_SCHEDULE: u32 = if matches!(option_env!("LOOPBACK_IMAGE_FILES"), Some(path) if !path.is_empty()) {
    168
} else {
    match option_env!("PEER_FORK") {
        Some(n) if matches!(n.as_bytes(), b"3") => 162,
        Some(n) if matches!(n.as_bytes(), b"4" | b"5" | b"6") => 164,
        _ => 160,
    }
};

// The extra pair follows the worker scheduling handles and namespaces.
pub const fn second_process(workers: usize) -> u32 { WORKER_SCHEDULE + 2 * workers as u32 }

// CREATE_CONTAINER takes the initial VM namespace; ATTACH_PROCESS_VM takes
// the returned container handle and another unstarted VM namespace.
pub const CREATE_CONTAINER: u32 = 0x4000_9100;
// Container operations use the high byte for the operation and the low
// 24 bits for a manager-local token. ECX remains available for the operand.
pub const CONTAINER_TOKEN: u32 = 0x00ff_ffff;
pub const ATTACH_PROCESS_VM: u32 = 0x4100_0000;
// ECX: address in manager RAM of two
// counts (argc, envc) followed by that many NUL-terminated byte strings.
pub const EXEC_CONTAINER: u32 = 0x4200_0000;
// Successful EXEC_CONTAINER also returns its PID in EBX. Query the latest
// accepted launch with its container handle and PID. Normal exit codes fit u8.
pub const CONTAINER_EXEC_STATUS: u32 = 0x4300_0000;
pub const EXEC_RUNNING: u32 = 256;
pub const EXEC_FAULTED: u32 = 257;

// Bind a dedicated kernel-service namespace before provisioning its first vCPU.
pub const ATTACH_SERVICE_VM: u32 = 0x4400_0000;
// Request permanent retirement of the container's vCPUs. Repeat until zero
// remain. Zero revokes the token. VMCS storage and memory stay reserved for the lifetime of this boot.
pub const STOP_CONTAINER: u32 = 0x4500_0000;
