# Scheduler modules

- [domain_layout.rs](domain_layout.rs) — Resolve auxiliary grants, VM identities and boot images.
- [vm_schedule.rs](vm_schedule.rs) — Placement, admission, translation and wake state for VMs and vCPUs.
- [monitor_cpu.rs](monitor_cpu.rs) — CPU startup, scheduling loop and vCPU selection.
- [fork_exec.rs](fork_exec.rs) — Fork and exec handoffs between reserved process groups. The launch grants select the VMs. Groups still share one exec lease and its backing descriptor table.
- [fork_signals.rs](fork_signals.rs) — Resolve a signal under one parent lock and publish to a live fork VM.
- [process_reclaim.rs](process_reclaim.rs) — Reset private execution contexts for reuse.
- [manager_dispatch.rs](manager_dispatch.rs) — Resource manager requests, container lifetime and hardware assignment.
- [image_calls.rs](image_calls.rs) — Resolve process executable grants and install validated replacement images.
- [syscall_dispatch.rs](syscall_dispatch.rs) — Dispatch syscall exits and publish the resulting process state.

### Idle execution

The scheduler skips a parked polling guest until its endpoint receives a wake or
CPU 0 advances the millisecond clock. Retirement takes priority over parking.
A poll wake cannot resume a suspended vCPU or satisfy a manager wait.
CPU 0 still polls the clock. Other idle CPUs use MONITOR/MWAIT where available
and spin otherwise. If the clock is unavailable the monitor declines to park
pollers because it cannot guarantee a rescan.
