# Diagnostics

Tools for inspecting and testing a running or locally built toy image:
host-side Python readers and smoke tests, plus small static probes run as
guest workloads or against the built shim. Most require diagnostic build
options; production images reject them.

- [syscall_exits.md](syscall_exits.md): how to rank syscall exits in QEMU and use the shim probes.
- [syscall_exits.py](syscall_exits.py): reads monitor-owned syscall counters from a local QEMU diagnostic boot.
- [test_syscall_exits.py](test_syscall_exits.py): unit tests for syscall_exits.py.
- [guest_status.py](guest_status.py): reads the Linux task report from a `LINUX_DIAGNOSTIC=1` image.
- [network_smoke_test.py](network_smoke_test.py): probes the monitor's UDP and HTTP services from another machine.
- [shim_stack_copy_probe.py](shim_stack_copy_probe.py): calls the built shim's local handler on the host.
- [vdso_probe.py](vdso_probe.py): checks a built `shim.bin.vdso` against a synthetic clock page.
- [local_syscall_entry_probe.S](local_syscall_entry_probe.S): static ELF exercising the shim's local syscall entry.
- [process_identity_probe.rs](process_identity_probe.rs): static probe of identity syscalls and register preservation.
