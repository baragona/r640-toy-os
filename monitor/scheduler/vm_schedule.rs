// SPDX-License-Identifier: GPL-2.0-only
//! Placement, admission, translation and wake state for VMs and vCPUs.
use super::{
    AtomicU32, AtomicU64, AtomicUsize, ReplyHint, VCPUS, VM_COUNT, WaitHint, core_rendezvous,
    vcpu_lifecycle,
};

pub(super) struct VmSchedule {
    pub(super) executable: AtomicUsize,
    pub(super) exec_generation: AtomicU32,
    pub(super) last_tsc: AtomicU64,
    pub(super) translations: core_rendezvous::CoreRendezvous,
    pub(super) placement: AtomicU32,
    pub(super) quantum: AtomicU32,
    // Reclamation waits for all admitted vCPUs to retire.
    pub(super) remaining: AtomicU32,
    // A workload exit publishes its status before its final vCPU retires.
    pub(super) exit_code: AtomicU32,
}
pub(super) static VM_SCHEDULES: [VmSchedule; VM_COUNT] = [const { VmSchedule {
    executable: AtomicUsize::new(usize::MAX),
    exec_generation: AtomicU32::new(0),
    last_tsc: AtomicU64::new(0),
    translations: core_rendezvous::CoreRendezvous::new(),
    placement: AtomicU32::new(0),
    quantum: AtomicU32::new(0),
    remaining: AtomicU32::new(0),
    exit_code: AtomicU32::new(u32::MAX),
} }; VM_COUNT];

pub(super) struct VcpuSchedule {
    pub(super) reply: ReplyHint,
    pub(super) cursor: AtomicUsize,
    // The thread-group lock serializes parking and waking. The timer only
    // uses this published hint to decide which groups to visit.
    pub(super) futex: WaitHint,
    // The manager publishes a backing slot before admission. A retiring queue
    // cannot be claimed again, and the slot is withdrawn only after VMCLEAR.
    pub(super) vmcs_index: AtomicUsize,
    pub(super) admission: vcpu_lifecycle::VcpuAdmission,
}
pub(super) static VCPU_SCHEDULES: [VcpuSchedule; VCPUS] = [const { VcpuSchedule {
    reply: ReplyHint::new(),
    cursor: AtomicUsize::new(0),
    futex: WaitHint::new(),
    vmcs_index: AtomicUsize::new(VCPUS),
    admission: vcpu_lifecycle::VcpuAdmission::new(),
} }; VCPUS];
