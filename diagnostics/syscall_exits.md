# Ranking syscall exits in QEMU

This guide explains how to count and rank the syscalls that leave a Linux
guest in a QEMU diagnostic boot, and how to run the related guest kernel probes.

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
x86-64 syscall number or guest kernel helper. Numbers above 496 share `other-nr` (497 on v2, 503 on v1).
On v2 and v3 boots, rows marked `futex` break down syscall 202. Exclude them from
exit totals. Queued waits may later expire or be interrupted. A wait
returning EAGAIN observed a changed word. Wake hits count calls that woke
at least one waiter. The error bucket includes unsupported operations.
QMP reads a running VM, so a snapshot may split an exit and its result.
The third samples all VMs in one pass per snapshot. Each output row starts
with the decimal VM index. Reused fork VM IDs accumulate counts across
executables, so correlate the interval with fork VM start and exit events.
Only syscalls forwarded to the monitor count as syscall exits.
Additional guest kernel CPUID exits are separate rows. Timer exits, page faults,
invalid instructions and calls completed without exits are outside this
profile. Counts measure exits, not successful calls or elapsed CPU time.

One 4 KiB page per vCPU stays in monitor memory. The serial header
identifies the base and page count. The reader observes the pages through
QMP without changing guest mappings. Guests have no access. Counts follow
a VM ID across process reuse. Sample a single deployment when comparing
workloads. Pages are read in sequence while execution continues, so the
sample boundaries can differ slightly across vCPUs.

## Reading time without an exit

The loader advertises a Linux 2.6 vDSO through `AT_SYSINFO_EHDR`. Its
`clock_gettime`, `gettimeofday` and `time` functions read one aligned
timestamp from the preceding read-only page. Core zero publishes milliseconds
on scheduler ticks. A delayed tick can leave a sample stale. If wall time
is unavailable, `time` falls back to syscall 201. The vDSO and guest kernel use the
same clock IDs and millisecond precision for `clock_getres`.

On direct syscalls the guest kernel reads the same page. Only thread CPU time
uses the scheduler's clock helper. Direct calls still exit for syscall
entry. Copies outside the permanent stack also exit. A future SMAP-enabled guest kernel
will need a supervisor alias or guarded access to this user-readable page.

To check symbol versions and timing conversions independently of the
monitor, run `python3 diagnostics/vdso_probe.py /tmp/linux/guest_kernel.bin.vdso`
on x86-64 glibc with the built artifact. For a workload measurement, compare
syscalls 228, 96, 201 and 229 and the guest kernel clock row over equivalent intervals.
Applications that issue raw syscalls bypass the vDSO.

## A clock-heavy Python comparison before direct guest kernel clock reads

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
| GuestKernel clock | 30,030 | 1 |
| GuestKernel copy-out | 30,029 | 0 |
| All other profiled exits | 354 | 354 |
| Total | 90,442 | 355 |

The program requests 30,001 timestamps. Startup and shutdown account for
the remaining clock traffic. Each eliminated syscall also avoided two
guest kernel exits. The 99.6% reduction applies to profiled exits in this loop.
It does not measure wall time or include scheduling and fault exits.

## Startup-inclusive profiles with the vDSO

Each row covers one successful application VM through exit status zero.
GuestKernel exits are additional to syscall exits. The last column ranks only
syscall numbers.

| Workload | Syscall exits | GuestKernel exits | Most frequent syscalls |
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

## Live workload intervals

Two 12-second QEMU samples with `--by-vm --seconds 12` during an ongoing
multi-container workload with repeated compiler launches. Counts sum the
syscall rows across VM IDs. Individual fork VMs can start during a sample.

| Interval | All syscall exits | poll | futex | mmap | munmap | rt_sigaction |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A | 20,258 | 11,670 | 4,212 | 439 | 298 | 256 |
| B | 21,396 | 12,126 | 4,496 | 552 | 418 | 256 |

One parent accounted for 11,668 and 12,124 poll exits respectively.
A later stack sample found eleven Python server threads in
`BaseServer.serve_forever` and one main thread waiting on a subprocess.
The packaged workload sets the server shutdown polling interval to 10 ms.

Read-only QMP sampling showed eleven separate single-fd POLLIN waits.
For a denser sample of one listener, match request and reply by endpoint index and
generation, discard requests whose generation changed during inspection,
and count each matched generation once. All 1,091 matched replies returned
zero with no events. Of 1,091 adjacent request pairs, 1,090 advanced their
absolute deadline by 10 ms and one by 16 ms. These are sampled intervals,
not a complete trace. The VM ID aggregates all threads.

A second run sampled each thread context in a burst of 100 QMP reads.
Across eleven distinct listeners, all 399 matched replies returned zero
with no events (1 to 50 matches per listener). Of 396 adjacent request
pairs, 395 advanced the deadline by 10 ms and one by 1,703 ms. A gap
between deadlines includes time before the next call. It does not measure
the timeout argument directly. Recheck both generation words after
reading the payloads and join on (endpoint index, generation), since the reply
page often still contains the previous result.

A separate read-only QMP sample checked the timeout argument directly.
Use the build's CPUS symbol and Cpu layout to read saved registers for
each listener vCPU. Filter on RAX = 7 (poll), then inspect RSI (nfds)
and the signed low 32 bits of RDX (timeout in milliseconds). In 50 rounds
across eleven vCPUs, 549 of 550 snapshots showed poll. All 549 requested
one fd and **10 ms**. These are register observations and can repeat a
call. Only the generation-matched RPC endpoint samples above count replies.

The parent's share of all syscall exits was 57.6% in A and 56.7% in B.
Eleven listeners waking every 10 ms could account for 1,100 calls per
second, consistent with the measured rate. This is workload-specific.
A readiness cache alone would still have to wait on every empty result.

The service already retains an empty poll until readiness, interruption
or its deadline. These are fresh timed waits. Waiting indefinitely for
a child or an incoming connection would break the server shutdown check.
Keep the requested deadline. Reducing these exits requires local syscall
entry and a guest timer with readiness notification, even for an idle fd.

## Process boundary

The target isolation boundary is the container application VM. Its ring-0
guest kernel will own process page tables and switch CR3 locally. Treat all processes
inside that VM as sharing the fate of its guest kernel. Keep service and driver VMs
separate. The monitor retains EPT, physical grants, revocation and vCPU
lifecycle. Guest page tables cannot grant access beyond EPT.

Today the monitor installs one process root and traps CR3. Fork still uses
another VM. A VMCS load of guest CR3 during scheduling is distinct from a
guest MOV to CR3. The diagnostic row
`vmexit cr3` counts trapped MOV instructions to or from CR3, including
rejected attempts. It excludes VMCS loads. Older builds leave this word
zero. A missing row alone cannot establish that local switching works.
Clearing the two CR3 controls alone would leave the current syscall path intact.

Migrate one application VM as a unit. Before allowing it to choose roots,
remove dependencies on fixed guest translations in monitor copies, signal
delivery and thread restoration. Use bounded grant offsets for shared buffers.
Keep the bootstrap and other VM roles on their existing policy. Verify that
two processes see different data at the same virtual address, share only
intentional mappings and switch without CR3 exits. Recheck grant revocation
on every core before reusing backing pages.

The monitor and the freestanding guest kernel compile the same local syscall list
in `linux_abi/guest_kernel_local_syscalls.rs`. Each number selects one guest kernel handler.
The monitor rejects conflicting registrations at compile time. Local entry costs no VM exit. Explicit copy hypercalls still exit.

The guest kernel copies clock results, the 390-byte `uname` record, and signal-mask
words directly within the permanently mapped initial stack. The loader
guarantees the full interval for every Linux role. Other buffers still use
checked monitor copies through a single assembly stub. The guest kernel, monitor
and profiler use the same `CopyOp` values for output and word exchange.
The monitor checks the full leaf before touching guest memory. A stack-backed
`uname` avoids service IPC and the copy exit. Local entry stays in the guest.
Run `diagnostics/guest_kernel_stack_copy_probe.py` with the guest kernel build directory to
exercise the compiled handler without a monitor. This includes `times(2)`,
which truncates published monotonic milliseconds to 100 Hz ticks and
returns zero for the four untracked process and child CPU counters.
The test also checks `getresuid` and `getresgid` against the scalar calls.
The guest kernel stores each ID in order. Destinations outside the permanent
stack and low ELF window require a copy hypercall. A fault ends the sequence immediately.
The userspace test substitutes NOPs for privileged STAC and CLAC in its
private code copy. Use the QEMU probe below to exercise SMAP and count exits.

The monitor now completes rt_sigaction on the original SYSCALL exit under
the same thread-group lock used for delivery. It uses the shared guest kernel
validator and snapshots overlapping input before copying out. No helper
exit is needed. Profile index 2 stays reserved for historical samples.
Local disposition changes still require synchronization with signal delivery.

The following measurements predate that change.

### Marginal signal-action cost

Two QEMU boots ran the same CPython 3.14.9 program with `-S` and different
iteration counts. Both exited zero. Use a fresh process with the default
SIGUSR1 disposition.

```python
import signal
sig = signal.SIGUSR1
for _ in range(iterations):
    assert signal.signal(sig, signal.SIG_IGN) == signal.SIG_DFL
    assert signal.signal(sig, signal.SIG_DFL) == signal.SIG_IGN
```

| Iterations | rt_sigaction exits | Exchange-record exits |
| ---: | ---: | ---: |
| 10 | 86 | 86 |
| 1,010 | 2,086 | 2,086 |
| Difference | 2,000 | 2,000 |

All other profiled counts matched. The additional 2,000 changes cost
4,000 profiled exits. This measures cost per operation. It does not
establish how often an application changes handlers after startup.

### Futex outcomes during multi-container startup

Two consecutive v2 QMP snapshots taken 30.91 seconds apart during browser
workload startup showed the following deltas for VM ID 5. Use `--by-vm`
and subtract rows for the same VM ID. These measurements precede browser
traffic and do not characterize the parent poll loop.

| Counter | First | Second | Delta |
| --- | ---: | ---: | ---: |
| syscall 202 | 20,413 | 60,503 | 40,090 |
| wake-empty | 9,799 | 29,034 | 19,235 |
| timed-wait-queued | 9,482 | 28,572 | 19,090 |
| wake-hit | 609 | 1,688 | 1,079 |
| wait-queued | 526 | 1,211 | 685 |
| wait EAGAIN | 0 | 0 | 0 |

The outcome deltas sum to 40,089 because the live reads can straddle a
call. Empty wakes and queued timed waits account for about 96% of calls.
A guest kernel could skip an empty wake only if it can rule out waiters across
all participating vCPUs without racing registration. The counters alone
cannot tell whether the timed waits expired or were woken.

The monitor owns the live wait records. The shared
[`FutexQueue`](../linux_abi/guest_kernel_local_syscalls/futex_queue.rs) applies a decoded request
while the monitor holds the thread-group lock across the word comparison
and registration. A wake can only consume a futex wait. An interrupted
wait returns EINTR without sampling the clock, even if the thread was
previously sleeping indefinitely.

WAKE and WAKE_BITSET still exit. They check the address and update the
queue under the thread-group lock without reading the user word. They can
skip the translation rendezvous where the VM permits concurrent syscalls.
Multi-vCPU fork VM retirement still requires a stop. Waits and unrecognized
operations retain the conservative stop. Exit counts alone cannot measure
the cost of those stops.

The same distinction applies to `getcpu`, `sched_getaffinity`,
`sched_getparam` and `sched_getscheduler`. They still exit, but the
thread-group lock suffices for the lookup and checked copy. None changes
page permissions. The separate fork VM retirement rule still applies.

On v3 boots, `timed-wait-expired` counts a queued futex wait when the
scheduler consumes its timeout. A wake that clears the wait before then
does not count, even if the deadline has passed. Sleep and interrupted
waits are excluded. A zero timeout or an absolute deadline already reached
returns ETIMEDOUT before queueing and counts in the error bucket.
This is a completion counter, so exclude it from both
exit totals and the six entry buckets. Compare deltas over the same VM
and interval, allowing for waits outstanding at either boundary.

### Checking an exit budget

Add `--max-exits N` to a QMP sample to fail above N profiled exits.
This sums syscall, guest kernel helper and CR3 exits across the selected VMs.
Futex outcomes describe exits already counted under syscall 202.
Use the same operation count or idle interval for both runs. Verify the
workload completed independently, since a stalled workload can emit zero
exits. Timer and other unprofiled exits remain outside this budget.

## Local entry

Linux guests use a single syscall entry path. VMX switches STAR, LSTAR
and FMASK. The guest kernel requires SMEP and SMAP. It finds its supervisor stack
via TR and the pinned GDT, then builds an IRET frame. Rust dispatches the
local calls, including private futex decisions. For nonlocal calls
the forwarding stub exits via CPUID with the original syscall arguments.
The monitor restores user state and reuses its existing dispatcher.

The guest kernel copies output and exchanges signal-mask words directly in the
permanent user stack and low ELF window. CR0.WP enforces read-only mappings.
The linker records the two REP instruction offsets and their recovery
offset in the final six bytes of the guest kernel image. The monitor reads
its own immutable copy. The fault fixup checks both the instruction address and the current user
operand (RSI on input, RDI on output). An input fault returns EFAULT before
writing the old mask. The thread mask changes only on success. Other pointers
still use the monitor. Page faults are separate from syscall exit counters.

A private wake on an aligned stack word can return zero locally. The monitor
marks the address bucket before comparing the word and clears it only under
the group lock when the queue proves absence. Fences on both sides prevent
a waiter and waker from both missing each other. A collision or stale nonzero
hint sends the wake through the normal syscall path.

The pinned stack path includes private bitset waits on either clock and
private bitset wakes. A zero bitset goes to the monitor for validation.
The guest kernel also compares aligned private waits in the pinned stack range.
A mismatch returns `EAGAIN` immediately, even for a timed wait. Equality must
still go to the monitor because it owns waiter registration and scheduling.
It registers before repeating the comparison. Heap addresses still require
monitor validation against the current mappings.

Use [local_syscall_entry_probe.S](local_syscall_entry_probe.S) as a static x86-64 ELF at 0x100000 with
separate code pages and no mapping at 0x118000. Run it in two simultaneous private containers. Each process checks 1,000 getpid, private wake, mismatched private wait and uname results,
then expects EFAULT for an unmapped uname buffer. It also installs a signal
mask from the ELF, attempts an invalid replacement and reads the mask back.
A heap-backed exchange then tests a mask with bit 48 set. The copy hypercall
must return all 64 bits of RDX.
Require a serial exit
status of zero before interpreting the counters. Status 77 means a check failed.

Nested QEMU/KVM on an R640. Counts are QMP totals across both processes.
The reflected column is a historical comparison from commit `12df318`.
Both processes exited with status zero in each run. These measurements predate the mismatched wait check.

| Counted exit | Reflected | LSTAR |
| --- | ---: | ---: |
| getpid | 2,000 | 0 |
| FUTEX_WAKE_PRIVATE | 2,000 | 0 |
| uname including the bad pointer | 2,002 | 0 |
| rt_sigprocmask | 6 | 0 |
| word-exchange helper | 4 | 0 |
| copy-out helper | 2 | 0 |
| exit | 2 | 2 |

This measures syscall and helper exits. The deliberate low-window page faults
still enter the monitor. This probe does not measure elapsed speed, blocked
waits, heap futexes, or a server workload.

The current probe also opens and closes 128 stream sockets per container
after the local checks. This phase was added after the historical comparison
above. With the one-frame byte rings, nested QEMU recorded 256 socket and 256
close exits in addition to the two final exits. Both containers returned
zero. This checks service RPC buffer reuse. It does not measure data transfer
between connected applications.

### Connected streams

The transport and the syscall path are separate. RPC and NIC endpoints use
the same [byte ring](../ipc/byte_ring.rs) publication and acknowledgement rules as
byte streams. A frame holds its buffer until acknowledged. There is no RPC
pipelining on one endpoint.

For a granted address and port, the two services exchange bytes through
[local streams](../ipc/guest_memory_layout/local_stream.rs) without building TCP segments.
The receiver's read-ahead buffer is private to the connection owner.
The applications still issue forwarded syscalls on both ends. Moving those
bytes directly between guest kernels requires granting each endpoint its own
writable pages, binding the grant to the open description across dup and
fork, and withdrawing access before reusing a byte ring. Each connection has
dedicated data pages. The services keep handshake flags on separate pages.

Measure connected reads and writes separately from socket setup and close.
Count syscall and copy-helper exits at both ends after connect and accept,
and verify the bytes received in each direction before reporting a result.

### Reuse after a process fault

Build [fork_reuse_probe.S](fork_reuse_probe.S) as an x86-64 PIE with a packaged
interpreter. Run it as the application in a private container pair with
`PRIMARY_FORK=1 PRIMARY_FORK_THREADS=1 MONITOR_SERIAL=1 SYSCALL_EXITS=1`.
Each child starts a helper that repeatedly opens and closes a socket. After
the first completed pair the leader executes INT3. The parent checks the
returned PID and SIGTRAP status before forking again. A final child exits 37.

On nested QEMU/KVM on the R640, VM 5 reported twelve `00030005` exceptions
then exit `00000025`. The parent made 13 fork and 13 wait4 calls and exited
zero. Require all three observations. Helper RPC counts vary with scheduling.
This exercises concurrent I/O without guaranteeing a pending reply at each
trap. It does not exercise processes with live descendants.

### Idle service wakeups

A private memory-stream service with no pending work can park until the next
request. The monitor arms the wait, then rechecks both the request rings and
outstanding fork inheritance. A timer tick cannot clear this wait.
Listeners, active streams, pending calls and hardware queues still need timed
polling because those sources can change without publishing a request.

This saves idle service dispatches. The park itself still exits, and the
monitor still handles forwarded calls. Measure idle dispatches separately
from syscall counts and host CPU usage.

The Docker launch recipe assigns the built-in request handler port 80 by
default. Set `REQUEST_HANDLER_PORT=0` to omit that listener. A workload
granted the same LAN port takes precedence and receives a raw byte stream.
