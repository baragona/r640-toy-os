# Scheduler modules

- [vm_schedule.rs](vm_schedule.rs) — Placement, admission, translation and wake state for VMs and vCPUs.
- [monitor_core.rs](monitor_core.rs) — Core startup, scheduling loop and vCPU selection.
- [fork_signals.rs](fork_signals.rs) — Resolve a signal under one parent lock and publish to a live fork VM.
- [manager_dispatch.rs](manager_dispatch.rs) — Resource manager requests, container lifetime and hardware assignment.
- [image_calls.rs](image_calls.rs) — Resolve process executable grants and install validated replacement images.
- [syscall_dispatch.rs](syscall_dispatch.rs) — Dispatch syscall exits and publish the resulting process state.
