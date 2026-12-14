# Ranking syscall exits in QEMU

Build the Docker `test-image` target with `--build-arg MONITOR_SERIAL=1`
and `--build-arg SYSCALL_EXITS=1` alongside the workload options. The
production target rejects both. Start QEMU with a fresh serial log and a
private local QMP socket, for example `-serial file:serial.log -qmp
unix:qmp.sock,server=on,wait=off`. Use the log from that boot only.

Run from the QEMU directory with paths adjusted to the checkout.

```sh
python3 diagnostics/syscall_exits.py
python3 diagnostics/syscall_exits.py --vm 4 --seconds 10
python3 diagnostics/syscall_exits.py --by-vm --seconds 10
```

The first command ranks all vCPUs since boot. The second samples one VM
during a workload. Each row shows a count, the exit type and the original
x86-64 syscall number or shim helper. Numbers above 503 share `other-nr`.
The third samples all VMs in one pass per snapshot. Each output row starts
with the decimal VM index. Reused worker slots accumulate counts across
executables, so correlate the interval with worker start and exit events.
A validated SYSCALL reflected to the shim still counts as one exit.
Additional shim CPUID exits are separate rows. Timer exits, page faults,
invalid instructions and calls completed without exits are outside this
profile. Counts measure exits, not successful calls or elapsed CPU time.

One 4 KiB page per vCPU stays in monitor memory. The serial header
identifies the base and page count. The reader observes the pages through
QMP without changing guest mappings. Guests have no access. Counts follow
a VM slot across process reuse. Sample a single deployment when comparing
workloads. Pages are read in sequence while execution continues, so the
sample boundaries can differ slightly across vCPUs.

## Reading time without an exit

The loader advertises a Linux 2.6 vDSO through `AT_SYSINFO_EHDR`. Its
`clock_gettime` and `gettimeofday` functions read one aligned timestamp
from the preceding read-only page. Core zero publishes milliseconds on
scheduler ticks. A delayed tick can leave a sample stale. Direct clock
syscalls consult the same published values for consistency. Thread CPU
time and unsupported requests still use the syscall path.

To check symbol versions and timing conversions independently of the
monitor, run `python3 linux_compat/tests/vdso.py /tmp/linux/shim.bin.vdso`
on x86-64 glibc with the built artifact. For a workload measurement, compare
syscalls 228 and 96 and the shim clock row over equivalent intervals.
Applications that issue raw syscalls bypass the vDSO.

## A clock-heavy Python comparison

On nested x86-64 QEMU/KVM, use the same CPython 3.14.9 image and
arguments on both builds. Collect VM 4 from boot through a zero process
exit, including interpreter startup. The paired run used five vCPUs,
8 GiB of guest memory and an offline deployment.

```sh
python3.14 -S -c 'import time; a=time.monotonic_ns(); t=[(time.monotonic_ns(),time.time_ns()) for i in range(10000)]; assert all(a<=x<=time.monotonic_ns() and y>1600000000000000000 for x,y in t); print(42)'
```

| Profile row | Before (4f7e2f4) | With vDSO (9433a8c) |
| --- | ---: | ---: |
| clock_gettime (228) | 30,029 | 0 |
| Shim clock | 30,030 | 1 |
| Shim copy-out | 30,029 | 0 |
| All other profiled exits | 354 | 354 |
| Total | 90,442 | 355 |

The program requests 30,001 timestamps. Startup and shutdown account for
the remaining clock traffic. Each eliminated syscall also avoided two
shim exits. The 99.6% reduction applies to profiled exits in this loop.
It does not measure wall time or include scheduling and fault exits.

## Startup-inclusive profiles with the vDSO

Each row covers one successful application VM through exit status zero.
Shim exits are additional to syscall exits. The last column ranks only
syscall numbers.

| Workload | Syscall exits | Shim exits | Most frequent syscalls |
| --- | ---: | ---: | --- |
| Python clock loop | 286 | 69 | rt_sigaction 66, openat 38, mmap 35 |
| Python SQLite, 1,000 in-memory inserts and sum check | 451 | 69 | stat 76, rt_sigaction 66, openat 62 |
| Dynamic Node, 10,000 Date.now checks | 561 | 92 | mmap 67, rt_sigaction 63, munmap 56 |
| GNU Make, write and verify a target under /tmp | 78 | 11 | rt_sigaction 10, fstat 9, newfstatat 8 |

Node used a 768 MiB guest pool with JIT disabled and single-threaded V8.
A separate packaged Node binary faulted during startup in both trials
with a 128 MiB pool, including one with JIT enabled. Those runs are
excluded. Make used its built-in file function without a shell or compiler.
All four profiles include runtime initialization. Measure steady-state
deltas separately before prioritizing signal setup over file operations.
