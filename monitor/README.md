# Monitor

The monitor is the microhypervisor: the only code that runs in VMX root mode after boot. It enforces the grants the [resource manager](../resource_manager/) assigns, isolates guest memory with EPT, confines Intel I350 DMA with VT-d, schedules vCPUs across CPUs and handles every VM exit. Drivers, services and container workloads run in sibling VMs above it.

Current limitations: the monitor still builds and owns process page tables, traps CR3 changes and runs a fork VM per ordinary fork; the plan is to move these into each container's guest kernel. [forwarded_linux_syscalls.rs](forwarded_linux_syscalls.rs) is the slow path for syscalls the guest kernel cannot handle locally and is meant to shrink over time. The monitor and the shared network and file service are trusted.

Subfolders: [boot/](boot/) (firmware handoff, CPU and PCI bring-up), [guest_memory/](guest_memory/) (submodules of `guest_memory.rs`).

- [rights.rs](rights.rs) — per-VM right namespaces and grants.
- [fork_state.rs](fork_state.rs) — ownership and lifecycle of a reserved exec image.
- [child_processes.rs](thread_group/child_processes.rs) — child process table and wait status for forked processes.
- [cpu_rendezvous.rs](cpu_rendezvous.rs) — tracks CPUs using a VM's translations so they can be revoked.
- [processor_discovery.rs](processor_discovery.rs) selects one enabled CPU per physical core from the firmware MADT. The boot CPU comes first. The rendezvous word leaves 63 CPU bits on x86-64. `SMP_CORES` can lower this ceiling.
- [dma_grant.rs](dma_grant.rs) — guest-RAM-to-frame conversion for DMA. The [page table](guest_memory/page_table.rs) type is shared with EPT.
- [exec_arguments.rs](exec_arguments.rs) — execve argument capture, interpreter lookup, /proc/self/exe and cmdline.
- [exit_dispatch.rs](exit_dispatch.rs) — interrupt handling and emulated clock, CPU and random-word exits.
- [exit_interruption_info.rs](exit_interruption_info.rs) — decodes VM-exit interruption info (NMI vs external).
- [forwarded_linux_syscalls.rs](forwarded_linux_syscalls.rs) — slow path for Linux syscalls forwarded by the guest kernel.
- [generation.rs](generation.rs) — typed versions for reusable resources and cache refresh.
- [guest_memory.rs](guest_memory.rs) — guest RAM, EPT, guest page tables, RPC endpoints and checked copies.
- [helper_thread_pool.rs](thread_group/helper_thread_pool.rs) — allocator for helper vCPUs and their RPC endpoints.
- [i350_mmio_grant.rs](i350_mmio_grant.rs) — monitor-side I350 queue register programming.
- [main.rs](main.rs) — monitor crate root and module list.
- [monitor_lock.rs](monitor_lock.rs) — closure-based spin lock for monitor-global state.
- [monitor_tests.rs](monitor_tests.rs) — host test harness (`rustc --test`).
- [nic_driver_calls.rs](../abi/nic_driver_calls.rs) — CPUID hypercall ABI for the NIC driver VM.
- [resource_manager_calls.rs](../abi/resource_manager_calls.rs) — CPUID hypercall ABI for the resource manager.
- [cpu_run_queue.rs](cpu_run_queue.rs) — ready bits and claim/yield for vCPU scheduling.
- [scheduler.rs](scheduler.rs) coordinates VM entry and exit. [Scheduler modules](scheduler/README.md) own CPU startup, scheduling state, manager calls, syscalls and fork signals.
- [serial_progress_log.rs](serial_progress_log.rs) — optional COM1 progress records for diagnostic boots.
- [signal_delivery.rs](thread_group/signal_delivery.rs) — Linux signal frames, dispositions and alternate stacks.
- [syscall_exit_profile.rs](syscall_exit_profile.rs) — per-vCPU VM-exit counters for diagnostics.
- [syscall_fuzz.rs](syscall_fuzz.rs) — host fuzz test of the forwarded syscall path.
- [topology.rs](../abi/topology.rs) — monitor CPU count and build-setting parser.
- [jit_reservation.rs](jit_reservation.rs) — partially backed executable address range.
- [vcpu_doorbells.rs](../ipc/vcpu_doorbells.rs) — lossless per-vCPU wake/sleep bits.
- [vcpu_switch.S](vcpu_switch.S) — VM entry/exit assembly stub.
- [virtual_tsc.rs](virtual_tsc.rs) — per-VM monotonic virtual time counter.
- [vcpu_lifecycle.rs](vcpu_lifecycle.rs) — vCPU admission states and runtime requests.
- [vmcs_fields.rs](vmcs_fields.rs) — VMCS field encodings.
- [vmx.rs](vmx.rs) — VMX enablement, VMCS setup and vCPU entry.
- [vtd_iommu.rs](vtd_iommu.rs) — VT-d IOMMU driver confining NIC DMA.
- [thread_group.rs](thread_group.rs) — Linux threads, futexes, clone/vfork/wait in fork VMs.
- [thread_group_tests.rs](thread_group/thread_group_tests.rs) — Thread, signal and process lifetime tests.
- [workload_package.rs](workload_package.rs) — read/pread/mmap of files packaged in the image.

- [boot.rs](boot.rs) groups firmware discovery and processor startup.
