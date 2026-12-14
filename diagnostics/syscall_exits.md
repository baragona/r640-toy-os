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
```

The first command ranks all vCPUs since boot. The second samples one VM
during a workload. Each row shows a count, the exit type and the original
x86-64 syscall number or shim helper. Numbers above 503 share `other-nr`.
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
