# Static CPython bring-up

Build on the arm64 Docker development VM. The native CPython runs the
build-time generators. GCC cross-compiles the static x86-64 Linux executable.

    docker buildx build -f workloads/python/Dockerfile --output type=local,dest=/tmp/toy-python workloads/python

On x86-64 Linux with strace and sudo, run:

    workloads/python/verify_linux.sh /tmp/toy-python/python /tmp/toy-python.trace

The verifier runs the interpreter as UID and GID 65534 inside a fresh
root containing only the executable. The frozen startup codecs allow the
interpreter to print 42 and exit zero. CPython still reports the missing
standard-library directories on stderr. The arithmetic check uses no files
from those directories.

The tested CPython 3.12.8 ELF is 6,969,896 bytes, SHA-256
`73af344598052fb34f647f5fa7a4e3dc669376fe0ca8b64b40e91f4685ed68d5`.
The native trace begins with two brk calls before ARCH_SET_FS.
The separately built probe-brk ELF checks the process break, touches both
ends of the newly allocated page, then shrinks the break and exits. It passed
on x86-64 Linux and under qemu-x86_64. Neither result exercises the toy OS.

The baseline musl image from commit 2276daf booted on DV768M2. The full LAN
smoke suite passed, including both HTTP services, UDP and ICMP. The Linux
HTTP suite also passed over WireGuard. Normal PXE configuration was restored
and compared byte-for-byte with its pre-test snapshot.

To select a Linux payload when building the toy, pass the local Docker build
context containing the previously built ELF. The default build still selects
the musl server.

    docker buildx build --build-context linux-payload=/tmp/toy-python \
      --build-arg LINUX_EXECUTABLE=python --target test-image --build-arg LINUX_DIAGNOSTIC=1 \
      --build-arg TOY_IPV4=0xc000020a --output type=local,dest=out .

The diagnostic kernel reports the Linux guest's first ENOSYS, exit status
and the last 256 bytes of each standard output stream over the lab UDP port.
Use only on an isolated lab network. Query it with:

    python3 diagnostics/guest_status.py SERVER_IP

The standalone process-break probe exited zero on R640 DV768M2 under the toy
OS. The test separately verified a zeroed page after shrinking and growing
the heap again in the host-side monitor tests.

Build the interpreter with frozen HTTP imports using the same Dockerfile and
`--target http-python`. Under QEMU user-mode Linux, its simple socket service
passed the existing Linux smoke suite. Its single-threaded HTTPServer and
stock threaded CLI both served the exact fixture and returned 404 for a missing
path. The CLI completed a second request while the first client held an
unfinished request open. The same file checks passed on native x86-64 Linux
in a chroot and private network namespace. These are packaging tests.

For the toy OS, select `LINUX_MODE=arithmetic`, `socket`, `file`, or
`threaded`. For file and threaded modes, set `LINUX_BIND` to the dotted
decimal equivalent of `TOY_IPV4`. Run `check_files.py SERVER_IP` for the
single-threaded stage, adding `--overlap` for the stock CLI.

On the first reporting CPython boot the R640 recorded Linux syscall 273
(set_robust_list) returning -38 (ENOSYS). That is the first unsupported call
observed, not necessarily the cause of termination. After adding the static
glibc RELRO transition, a subsequent boot reached its SSE memory copy routine.
QEMU user mode also faulted running the arithmetic ELF with an unrecognized
CPU vendor and successfully printed 42 with its Intel vendor model.

On the next physical arithmetic boot, the monitor reported stdout `42\n`
and `exit_group(0)` for the original 6,969,896-byte executable. The two
missing-prefix warnings on stderr matched the ordinary Linux empty-root run.
The first ENOSYS was still set_robust_list. The test machine's default PXE
selection was restored immediately after image transfer.

The Python socket stage passed the root, fresh per-request echo, split-header,
404 and 405 tests on DV768M2 from both the LAN and WireGuard. Its interpreter
(with the frozen HTTP modules) has SHA-256
`27705e238b5a83d72ae0f2117bde596dcecfb08964db24b56545f84b8b720a44`.
A separate static pthread probe exited zero on the same R640 under the toy OS.
It created two worker threads, checked independent TLS, synchronized through
a mutex and condition variable, and joined both threads.

The single-threaded standard-library handler passed on DV768M2 from the LAN
and WireGuard. Both clients fetched the exact 35 bytes of `/www/hello.txt`
and received HTTP 404 for a missing file. CPython checks the close-on-exec
descriptor flag on its first file open. On the R640, stat succeeded while
open raised EINVAL until the guest implemented that descriptor operation.

The stock CLI also passed on DV768M2 with the numeric bind address and
`--directory /www`. The overlap check holds the first request's headers
open, finishes a second request, then terminates the first set of headers
and checks both file bodies. It passed separately on the LAN and WireGuard.
Waiting for the listener between poll queries must let another Linux thread
run. Each Linux thread slot now has its own IPC endpoint, so each can have one outstanding kernel request.

To rebuild the stock CLI image for this server from the repository root:

    stage=$(mktemp -d)
    docker buildx build -f workloads/python/Dockerfile --target http-python \
      --platform linux/amd64 --load -t toy-python:http-python workloads/python
    skopeo copy docker-daemon:toy-python:http-python "oci:$stage/image:latest"
    python3 workloads/container_images/package_oci.py "$stage/image" "$stage/payload" --tag latest
    docker buildx build --build-context linux-payload="$stage/payload" \
      --build-arg LINUX_EXECUTABLE=image-init --build-arg LINUX_MODE=threaded \
      --build-arg TOY_IPV4=0xc0a801fd -o type=local,dest=/tmp/toy-stock-server .
    python3 workloads/python/check_files.py 192.168.1.253 --overlap

The shared-core probe on DV768M2 exited zero after checking a poll timeout,
EAGAIN on nonblocking accept, and reading and changing the listener flags.
The default production Docker target rejects enabled diagnostic or fault-test
flags. Select the explicit test-image target for instrumented firmware.

## Published static CPython

The alternate payload is CPython 3.12.7 from Astral’s 20241016
python-build-standalone release, targeting x86-64 Linux with static musl.
The packaging stage verifies the archive checksum and copies the executable
byte for byte. Its SHA-256 is
`5d65244413b3828072a1d004999529b03ab9b5adece1987f083adc074e8ba898`.
The Linux executable is 25,985,664 bytes. The companion ZIP holds upstream
Python sources and encodings needed by this demo. The kernel sibling serves it
read-only at `/lib/python312.zip`. The archive is packaged with the x86-64
interpreter, so cross-platform Docker builders need amd64 emulation.

    stage=$(mktemp -d)
    docker buildx build -f workloads/python/upstream.Dockerfile \
      --platform linux/amd64 --load -t toy-python:upstream workloads/python
    skopeo copy docker-daemon:toy-python:upstream "oci:$stage/image:latest"
    python3 workloads/container_images/package_oci.py "$stage/image" "$stage/payload" --tag latest
    docker buildx build --build-context linux-payload="$stage/payload" \
      --build-arg LINUX_EXECUTABLE=image-init --build-arg LINUX_MODE=threaded \
      --build-arg TOY_IPV4=0xc0a801fd -o type=local,dest=/tmp/toy-upstream-efi .
    python3 workloads/python/check_files.py 192.168.1.253 --overlap

The lab address and port belong to DV768M2. Both build commands run from
the repository root. Run the last command after booting the EFI image.
The check compares the file body and HTTP status, tests a missing path and
completes one client’s request while a second client still has unfinished
headers. The OCI command binds to `0.0.0.0` on port 8080 and serves `/www`.

On 2026-12-08, DV768M2 booted the production EFI image with SHA-256
`a77f3068718190783d506ccd1a197bc5420b69d873138dffa97f502bb8f4a181`.
The overlap check passed from both the LAN and WireGuard. The live response
reported `SimpleHTTP/0.6 Python/3.12.7` and the expected 35-byte body.
The one-boot PXE configuration on wagmi was restored after image transfer.

### Pre-fork Python workloads

Package the amd64 interpreter, shared libraries and application as an
[OCI image](../container_images/oci.md). Set Entrypoint, Cmd and Env in the
image. Pass the imported payload as `linux-payload` with
`LINUX_EXECUTABLE=image-init` and `LINUX_MODE=python-prefork` to reserve a
128 MiB address space for the master and a separate one for a worker.

The single-threaded master can fork one worker using the glibc child-TID form.
The worker gets a private memory copy and inherits the working directory, signal
mask, listening socket, pipes and open files. Inherited packaged-file descriptors
share their read offsets. The master can wait for the worker or poll with
`waitpid(-1, WNOHANG)`.

Prefork processes can create up to eight anonymous shared mappings of one page
each. A fork inherits the same physical frames. Each process can change its own
read/write permissions or unmap independently, and an exec drops its mappings.
The frames cannot be executed. `syscall_probes/probe_shared_fork.c` checks that a child
write reaches the parent only through the shared mapping.

The kernel guest accepts one TCP listen port, configured at image build time
with `LINUX_LISTEN_PORT` (default 8080).

A prefork image can reserve one additional writable file at an absolute path
with the Docker build argument `LINUX_RUNTIME_FILE`. For an application log,
leave the path out of the immutable file manifest and let the server create it.
It uses one temporary inode, supports append, and is discarded on reboot.

To let the worker run a packaged executable, set `LINUX_EXEC_CHILD` to its
absolute guest path, such as `/bin/sh`, and include its ELF interpreter and
libraries in the payload. The worker can use `vfork`, redirect pipes and call
`execve` with arguments and an environment. A successful exec starts the image
in a separate VM and releases the worker to read the pipes and wait for the
exit status. After a normal process exit, the same VM can run a fresh copy of
the packaged executable. An ordinary fork child can also replace its image
and keep its PID and inherited descriptors.

When a container grants private worker VMs, a multithreaded process can
also use `vfork` to launch a program. The child gets a private memory copy
and only the calling thread. All parent threads wait until exec or exit.
Writes by the child before exec are invisible to the parent.

Set `LINUX_EXEC_THREADS` to reserve pthread contexts for the prefork exec
child. They take turns on its scheduling grant. Each has its own
VMCS, trap stack and socket request RPC endpoint. The two-thread build lends RPC endpoint 1 to the
second pthread, leaving one for the original Linux process. Builds with three
or more contexts allocate additional RPC endpoints. The default exec child has
one thread.

With a six-thread watchdog and the 128 MiB prefork image, set
`LINUX_CORE_THREADS=15` to reserve fifteen contexts for the process it forks
and execs. The core has one scheduling grant and its own descriptor table.
`probe_exec_feedback.c --passenger-core` exercises both generations and
checks that the grandchild can report its identity over the inherited socket.

The two-worker Passenger/Django run on the diskless R640 uses
`LINUX_PREFORK_MIB=512`, `LINUX_EXEC_THREADS=6` and `LINUX_CORE_THREADS=17`.
On the Linux reference, Passenger core briefly had 17 live threads while
starting the workers and settled at 15. To check that a blocked dependency
leaves the other worker available, hold a disposable Redis GET reply after
Redis returns it. From a separate HTTP connection, read a known chat from an
immutable SQLite fixture and check its UUID and title. Release Redis only
after that response arrives, then check the returned Redis value and the
distinct worker PIDs.

For worker recovery, keep the Redis reply held and have the other worker
send `kill(pid, SIGKILL)`. The Redis connection must close before its reply
is released. The surviving PID must serve the same database record, then
complete a second pair of overlapping requests with a new PID. Linux and
the 17-thread R640 release image both passed four consecutive cycles. Both
returned HTTP 502 to the client whose worker was killed. Passenger uses
`kill(pid, 0)` to check child existence during cleanup.

Workers in the same container can probe or send SIGKILL to a live sibling
with the same parent. The parent checks both PIDs against its live child
slots. A parent can still probe an exited child until it collects the
status. A sibling loses access when either process exits.

Set `LINUX_RESTART_ON_TEMPFAIL=1` to supervise the prefork service. When the
master is down to its main thread, its worker and subprocess have exited, and
it calls `exit_group(75)`, the supervisor launches the original command with
a fresh PID and address space. The kernel guest retains its filesystem,
including any socket paths the previous service left behind. Each process
starts with fresh descriptors. Supervision is off by default.

Use a private tmpfs mount and open the database under it, for example
`/tmp/db`. The database and journal share the mount budget. Closing the
connection preserves the files until the container stops.

[The fork probe](syscall_probes/fork.py) checks identities, exit status, parent memory
and slot reuse. [The subprocess timeout probe](syscall_probes/subprocess_timeout.py)
checks that the primary process can launch its packaged interpreter, terminate
a timed-out child and reuse the slot. It also kills a child repeatedly calling
`getpid` and checks the next interpreter launch. Run it with a private container pair
and at least one primary worker (`PRIMARY_FORK=1`). Include the interpreter
path in the OCI image's executable list.

In the prefork profile, `LINUX_THREAD_POOL` sets the shared helper budget.
`PRIMARY_FORK` sets the child budget for a threaded exec group. With no
explicit budget, each core thread gets capacity for one child, subject to
space in the report page when diagnostics are enabled.
The core and exec thread counts accept integer budgets instead of presets.
A worker may lease available helpers up to its process limit. The current
per-process ceiling is 61 contexts including the leader, subject to the
image's RPC endpoint and stack layout. `LINUX_WORKER_VCPUS` controls how many
of those threads can run simultaneously, up to the thread context budget.

Private container images allocate `PRIMARY_FORK_THREADS` helpers separately
from the primary process and its exec slot. Each child already has a leader.
By default the pool provides enough extra contexts to match the primary's
thread budget for every child, leaving space for a connection per child on each
private link where possible. When space is tight, the pool and each link
split the remaining page pairs equally after the minimum stream reservation.
Explicit budgets take precedence. Endpoint pages and
doorbell IDs bound the pool. Set an explicit total to reserve fewer or more contexts,
or zero for single-threaded children. The shared pool can span
multiple 64-bit words across workers. Each helper needs an RPC endpoint
and a saved CPU context. The service maps request pages read-only and
reply pages read-write in its own 2–4 MiB window. Each private stream
connection reserves two of the window’s 512 pages and each service pair
reserves two more for control. The remaining page
pairs accommodate up to 255 RPC endpoints with byte-sized IDs. The application uses its
own address space at the same addresses. File lock ownership scales with the number of
process tables. Packaged file descriptors share the service's reply pages.
Process slots still require worker VMs. UEFI reserves their RAM at boot
so the image no longer embeds each worker’s memory bank.

On an R640 with the 40-helper, two-vCPU configuration, one Django worker
started and joined eight event-blocked threads twice while a second worker
served a database-backed HTTP request. The first worker then started 20
threads, hit the workload limit, joined one, and started a replacement.
In three further requests, 20 threads in the same process each computed a
verified digest and reported their vCPU through Linux `getcpu`. Both
vCPUs ran threads in each request. An earlier repeat returned HTTP 502.
Its cause is unknown.

## Files

- [Dockerfile](Dockerfile): cross-builds static CPython and the syscall probes; `http-python` and `arithmetic-python` stages.
- [upstream.Dockerfile](upstream.Dockerfile): image from the pinned python-build-standalone musl CPython.
- [upstream_stdlib.py](upstream_stdlib.py): zips the upstream stdlib sources the HTTP demo needs.
- [freeze_http.py](freeze_http.py): adds the stdlib HTTP CLI imports to CPython's freezer.
- [single_http.py](single_http.py): minimal `http.server` serving `/www`; embedded into the EFI image.
- [socket_http.py](socket_http.py): HTTP smoke-suite server using only `socket`; embedded into the EFI image.
- [check_files.py](check_files.py): host check of the static file handler, optionally with concurrent clients.
- [verify_linux.sh](verify_linux.sh): trace the executable on x86-64 Linux in an empty root.
- [http_document_root/](http_document_root/README.md): static content served at `/www`.
- [syscall_probes/](syscall_probes/README.md): small Linux ABI probe programs.
