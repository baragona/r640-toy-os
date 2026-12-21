# Diagnostics

Tools for inspecting and testing a running or locally built toy image:
host-side Python readers and smoke tests, plus small static probes run as
guest workloads or against the built guest kernel. Most require diagnostic build
options; production images reject them.

- [test_network_smoke.py](test_network_smoke.py) — Checks the EPT diagnostic report decoder.
- [syscall_exits.md](syscall_exits.md): how to rank syscall exits in QEMU and use the guest kernel probes.
- [syscall_exits.py](syscall_exits.py): reads monitor-owned syscall counters from a local QEMU diagnostic boot.
- [test_syscall_exits.py](test_syscall_exits.py): unit tests for syscall_exits.py.
- [guest_status.py](guest_status.py): reads the Linux task report from a `LINUX_DIAGNOSTIC=1` image.
- [network_smoke_test.py](network_smoke_test.py): probes the monitor's UDP and HTTP services from another machine. The optional fault probe belongs to the demo guest. Build the diagnostic image with `LINUX_DIAGNOSTIC=1 APP_FAULT_TEST=1` on an isolated network. The smoke test compares the guest’s requested address with the monitor’s fatal EPT record. The production target rejects both flags.
- [guest_kernel_stack_copy_probe.py](guest_kernel_stack_copy_probe.py): calls the built guest kernel's local handler on the host.
- [vdso_probe.py](vdso_probe.py): checks a built `guest_kernel.bin.vdso` against a synthetic clock page.
- [fork_reuse_probe.S](fork_reuse_probe.S) — reap faulted multithreaded children and reuse a single fork VM.
- [local_syscall_entry_probe.S](local_syscall_entry_probe.S): static ELF exercising the guest kernel's local syscall entry.
- [process_identity_probe.rs](process_identity_probe.rs): static probe of identity syscalls and register preservation.

[Live migration](live_migration.md) describes what a future restore test must preserve across hosts.

[Runtime deployment](runtime_deployment.md) defines the single-boot acceptance test and removal checklist.
- [container_clone.md](container_clone.md) defines cold and warm clone measurements.
- [container_clone.py](container_clone.py) checks latency samples against the warm target.
- [test_container_clone.py](test_container_clone.py) checks percentile boundaries and incomplete samples.
- [test_qemu_control.py](test_qemu_control.py) checks transfer boundaries and partial uploads.
- [qemu_control.py](qemu_control.py) sends a request through a private QEMU shared RAM file. See [runtime deployment](runtime_deployment.md).
- [qemu_http.py](qemu_http.py) sends a TCP request over an unpaired private service Ethernet link in an isolated QEMU test.
- [qemu_concurrent.py](qemu_concurrent.py) checks concurrent deployment, replacement and independent private HTTP links.
- [qemu_restart.py](qemu_restart.py) checks repeated runtime launch, HTTP, teardown and stale container tokens on a single boot.

## Diagnosing guest timeouts

Build the Docker `test-image` target with `--build-arg MONITOR_SERIAL=1 --build-arg DIAGNOSTIC_CLOCK_DIVISOR=20`
to run an unchanged test with 20 host seconds per guest second. Confirm the
serial log contains `toy clock_divisor 0 00000014` (the divisor in hex).
The default is 1. Production builds reject any other value.

Guest monotonic and wall clocks advance more slowly, including vDSO reads
and deadlines based on those clocks. Guest sleeps and readiness retries
can take correspondingly longer. Host watchdogs, CPU accounting and
scheduler quanta keep their usual timing.

Record the divisor alongside the result. A pass only with a slower clock
is evidence of timing sensitivity. Keep it separate from normal test
results and rerun at divisor 1 before declaring a timeout fixed.
