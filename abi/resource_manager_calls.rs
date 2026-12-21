#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Private CPUID hypercall ABI for the resource manager: quanta, affinity, grants, revocation, page maps and waits.
// Subleaf is the requested value. The low 15 bits of a handle-bearing leaf select a
// scheduling right in the manager's private namespace.
pub const HANDLE_BITS: u32 = 15;
pub const HANDLE_MASK: u32 = (1 << HANDLE_BITS) - 1;
pub const SET_QUANTUM: u32 = 0x4071_0000;
pub const SET_AFFINITY: u32 = 0x4072_0000;
// Select every CPU in this schedule grant, including those above bit 31.
pub const USE_GRANTED_CPUS: u32 = 0x4073_0000;
// EAX returns the vCPU limit and EBX the low 32 bits of the CPU mask.
pub const CAPACITY: u32 = 0x4074_0000;
pub const WAIT: u32 = 0x4076_0000;
pub const WAIT_HANDLE: u32 = 5;
pub const REMAINING_COUNT: u32 = 0x4077_0000;
pub const GRANT: u32 = 0x4078_0000;
pub const REVOKE: u32 = 0x4079_0000;
// The selected scheduling right identifies the VM. Return the handle of
// its namespace if the caller holds one.
pub const FIND_NAMESPACE: u32 = 0x408f_0000;
// Select a scheduling handle. EAX and EBX return the signal and retire
// handles for its VM, independently returning u32::MAX for an absent right.
pub const FIND_CONTROL: u32 = 0x4090_0000;
pub const MAP_READ: u32 = 0x407b_0000;
pub const MAP_WRITE: u32 = 0x407c_0000;
pub const UNMAP: u32 = 0x407d_0000;
pub const PAGE_BASE: u32 = 20;
pub const GRANT_PAGE_COUNT: usize = 4;
pub const PAGE_WINDOW: usize = 0x1c0000;
pub const SUSPEND: u32 = 0x407e_0000;
pub const RESUME: u32 = 0x407f_0000;
pub const CREATE_VCPU: u32 = 0x4080_0000;
pub const EXIT_STATUS: u32 = 0x4081_0000;
pub const BIND_REPLY: u32 = 0x4085_0000;
// ECX selects the logical endpoint. EAX is its handle, EBX the bound reply
// handle. A missing right is reported as u32::MAX.
pub const FIND_RPC_ENDPOINT: u32 = 0x408e_0000;
// ECX carries the endpoint handle returned by FIND_RPC_ENDPOINT.
pub const UNBIND_REPLY: u32 = 0x4086_0000;
pub const CREATE_VM: u32 = 0x4087_0000;
pub const ASSIGN_DEVICE: u32 = 0x4088_0000;
// Return the live device assignment handle for the selected namespace.
pub const FIND_DEVICE: u32 = 0x408d_0000;

// CREATE_VM packs the scheduling handle, workload argument and initial wait
// bit into ECX. The handle width matches the leaf selector.
pub const CREATE_PARKED: u32 = 1 << 31;
pub const fn create_operand(handle: u32, argument: u16, parked: bool) -> u32 {
    assert!(handle <= HANDLE_MASK);
    handle | ((argument as u32) << HANDLE_BITS) | if parked { CREATE_PARKED } else { 0 }
}

// Maximum ordinary heap growth after loading the ELF and its interpreter, in 4 KiB pages.
pub const SET_HEAP_PAGES: u32 = 0x4089_0000;

pub const ASSIGN_MEMORY: u32 = 0x408a_0000;
// Return a currently available memory-bank handle in the manager namespace.
pub const FREE_PAGE_POOL: u32 = 0x408c_0000;
pub const CANCEL_MEMORY: u32 = 0x408b_0000;

// CREATE_CONTAINER takes a namespace and grants; ATTACH_PROCESS_VM takes
// the returned container handle and another unstarted VM namespace.
pub const CREATE_CONTAINER: u32 = 0x4091_0000;
// Container operations use the high byte for the operation and the low
// 24 bits for a manager-local token. ECX remains available for the operand.
pub const CONTAINER_TOKEN: u32 = 0x00ff_ffff;
pub const ATTACH_PROCESS_VM: u32 = 0x4100_0000;
// ECX points into manager RAM at a little-endian u32 payload length,
// followed by argc and envc bytes and exactly that many NUL-terminated
// strings. The payload length includes both counts but excludes itself.
pub const EXEC_CONTAINER: u32 = 0x4200_0000;
// Successful EXEC_CONTAINER also returns its PID in EBX. Query the latest
// accepted launch with its container handle and PID. Normal exit codes fit u8.
pub const CONTAINER_EXEC_STATUS: u32 = 0x4300_0000;
pub const EXEC_RUNNING: u32 = 256;
pub const EXEC_FAULTED: u32 = 257;

// Bind a dedicated service namespace before provisioning its first vCPU.
pub const ATTACH_SERVICE_VM: u32 = 0x4400_0000;
// Repeat while the return value counts live vCPUs. Zero completes teardown:
// revoke rights and storage, release threads, scrub RAM and return
// memory banks and VMCS storage. Only groups with fully withdrawn private
// endpoints can reuse launched VM identities. Recreating a group issues
// a fresh token. A service cannot remap a withdrawn stream until the old
// peer also withdraws and the monitor scrubs both ends.
pub const STOP_CONTAINER: u32 = 0x4500_0000;

/// Manager-issued identity. Zero and error replies are never valid IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct ContainerId(u32);

impl ContainerId {
    pub fn from_token(token: u32) -> Option<Self> {
        (1..=CONTAINER_TOKEN).contains(&token).then_some(Self(token))
    }

    pub fn token(self) -> u32 { self.0 }

    pub fn from_leaf(leaf: u32) -> Option<Self> {
        Self::from_token(leaf & CONTAINER_TOKEN)
    }

    pub fn call_leaf(self, operation: u32) -> u32 {
        assert_eq!(operation & CONTAINER_TOKEN, 0);
        operation | self.0
    }
}

#[test]
fn container_ids_preserve_the_operation_and_reject_error_replies() {
    for token in [1, 256, CONTAINER_TOKEN] {
        let id = ContainerId::from_token(token).unwrap();
        let leaf = id.call_leaf(STOP_CONTAINER);
        assert_eq!(leaf & !CONTAINER_TOKEN, STOP_CONTAINER);
        assert_eq!(ContainerId::from_leaf(leaf), Some(id));
    }
    assert_eq!(ContainerId::from_leaf(STOP_CONTAINER), None);
    assert_eq!(ContainerId::from_token(CONTAINER_TOKEN + 1), None);
    assert_eq!(ContainerId::from_token(u32::MAX), None);
}

/// Requested operations within the supplied namespace. They cannot confer
/// authority over another VM or enlarge the reserved address space.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct ContainerGrants {
    pub attach_fork_vm: bool,
    pub managed_exec: bool,
}

impl ContainerGrants {
    const NAMESPACE: u32 = 0x00ff_ffff;
    const FORK: u32 = 1 << 24;
    const EXEC: u32 = 1 << 25;

    pub fn launch_packet(self, namespace: u32) -> u32 {
        assert!(namespace <= Self::NAMESPACE);
        namespace | (self.attach_fork_vm as u32 * Self::FORK)
            | (self.managed_exec as u32 * Self::EXEC)
    }

    pub fn decode_launch(packet: u32) -> Option<(u32, Self)> {
        if packet & !(Self::NAMESPACE | Self::FORK | Self::EXEC) != 0 { return None; }
        Some((packet & Self::NAMESPACE, Self {
            attach_fork_vm: packet & Self::FORK != 0,
            managed_exec: packet & Self::EXEC != 0,
        }))
    }
}

#[test]
fn launch_grants_are_independent_of_namespace_bits() {
    for attach_fork_vm in [false, true] {
        for managed_exec in [false, true] {
            let grants = ContainerGrants { attach_fork_vm, managed_exec };
            for ns in [0, 1, ContainerGrants::NAMESPACE] {
                assert_eq!(ContainerGrants::decode_launch(grants.launch_packet(ns)), Some((ns, grants)));
            }
        }
    }
    assert_eq!(ContainerGrants::decode_launch(1 << 26), None);
}

// The trusted host publishes one request at a time to manager-private RAM.
// The first two bytes are the host wake generation and manager completion.
// Byte 3 acknowledges dispatch so an in-flight stop can sleep on retirement
// events. The host reads the returned container token only at completion.
pub const REGISTER_CONTROL: u32 = 0x4092_0000;
pub const CONTROL_BYTES: usize = 4096 - CONTROL_HEADER;
pub const IMPORT_BYTES: usize = 128 * 1024;
pub const CONTROL_HEADER: usize = 20;
pub const STAGE_IMAGE: u32 = 0x4093_0000;
