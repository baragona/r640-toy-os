# Native Redis health check

On December 19, 2026, the full published Linux/amd64 Redis image passed
the native exec check in nested QEMU/KVM on an R640. In a private network
with a second container, the observed sequence was

1. The image's `/bin/sh` ran `/usr/local/bin/docker-entrypoint.sh` and
   replaced itself with `redis-server --save '' --appendonly no`.
2. Redis logged `Ready to accept connections`. The manager started the
   image's `redis-cli ping` as a separate process in the same container.
3. The client printed `PONG`, exited 0 and the manager reported health
   status 0. The second container then began its startup script.

The boot used diagnostic markers for stdout and process exits. Packaging
still resolves the initial script interpreter before boot. The shell's
subsequent `execve` runs inside the toy OS. The check below uses the same
server command and health check with loopback alone.

```bash
stage=$(mktemp -d)
tools=workloads/container_images
skopeo --override-os linux --override-arch amd64 copy \
  docker://docker.io/library/redis@sha256:fc5ecd863862f89f04334b7cbb57e93c9790478ea8188a49f6e57b0967d38c75 \
  "oci:$stage/image:5.0"
python3 "$tools/package_oci.py" "$stage/image" "$stage/payload" --tag 5.0 \
  --cmd redis-server --save '' --appendonly no
printf '%s\n' redis-cli ping > "$stage/payload/container-exec.argv"
docker buildx build --build-context linux-payload="$stage/payload" \
  --build-arg LINUX_MODE=container --build-arg LINUX_EXECUTABLE=image-init \
  --build-arg LINUX_EXEC_CHILD=/usr/local/bin/redis-cli --build-arg LINUX_LISTEN_PORT=6379 \
  --build-arg CONTAINER_EXEC_AFTER_LISTEN=1 --build-arg WORKLOAD_NETWORK=loopback \
  --build-arg LINUX_DIAGNOSTIC=1 --target test-image -o type=local,dest="$stage/efi" .
```

Set the existing `TOY_IPV4`, `TOY_GATEWAY` and `LINUX_BIND` build arguments
for the test machine's LAN when using the diagnostic interface. The UDP
diagnostics report the console (`stdout`, padded to 256 bytes) and exit
records (`process-exits`, padded to 128 bytes). Check for both the client's
reply and its exit record. Build artifacts contain the selected image files.

The earlier reduced-image run also passed Python SET/GET across one pair of native
containers. The paired deployment below runs both copies inside one toy monitor.

For a client image, put one IPv4 address and service name per line in a
`service-hosts` file in its payload directory, for example
`10.78.0.2 redis`. Use the address assigned on that deployment's network.
The build adds the records to that image's `/etc/hosts` and rejects duplicate
names. Each deployment can use the name `redis` independently. The network
attachment and routing for that address must be configured separately.

For the two-kernel private network build, add a `peer-payload` build context
and set `PEER_EXECUTABLE` to its packaged executable name. Set
`WORKLOAD_NETWORK=private`, with `TOY_IPV4` and `PEER_IPV4` set to distinct
IPv4 host addresses in the same /24 (for example `0x0a4e0002` and
`0x0a4e0003`). The auxiliary VM runs the peer image's network and file service. In this profile the
manager uses the physical NIC's former VM slot for the peer process. It
creates a second container, binds its reply channel to the peer kernel,
and resumes the process after the first container's health check exits zero. Each
kernel writes one Ethernet page and reads the other. The physical NIC has
separate pages. LAN diagnostics are unavailable on this private path.

Set PRIVATE_STREAM=1 with WORKLOAD_NETWORK=private to give the two kernel
services one full-duplex byte stream on their granted TX/RX pages. The
services select it for a connection to the configured peer IP and port.
Connect, accept, poll/epoll, reads, writes and half-close operate on those
pages. This profile has no inter-container Ethernet dispatcher. Loopback
remains available for the Redis health command. Each pair of pages supports
one live connection at a time. Once both endpoints close their last
descriptor, the client can reconnect to the same listener. The services
discard unread bytes before reusing the rings. A half-close keeps the
connection allocated.

### Grant a destination

By default a private stream pair uses each image’s own IPv4 address and
listening port. Set `STREAM_TARGET_IPV4` to `TOY_IPV4` to grant the peer
a connection to that address at `LINUX_LISTEN_PORT` without also granting a
reverse dial on the same region. The recipe installs the two endpoint
rights when building the service images. Connections still run through the
two services. Replacing a grant requires rebuilding the deployment.

### Share one loopback port

With a private stream pair, set `STREAM_TARGET_IPV4=0x7f000001` and
`LINUX_LISTEN_PORT=80` to let the peer connect to the primary at
`127.0.0.1:80`. The primary can bind loopback or the wildcard address.
The peer sees a loopback source address. Other loopback ports stay local
to each container. Each still has its own filesystem and service kernel.
Each grant supports one live connection at a time.

### Two upstream services

To connect the primary process to two services at once, supply a
`second-payload` build context in addition to `peer-payload`. Set
`SECOND_STREAM_EXECUTABLE` to the packaged executable basename,
`SECOND_STREAM_IPV4` to a third address in the same /24, and
`SECOND_STREAM_PORT` to its listening port. Use `LINUX_WORKER_VCPUS=1`.
Add both destinations to the primary image’s `service-hosts` file if it
uses names. For example, a second service at `0x0a4e0004` can be named
with the line `10.78.0.4 cache`.

The extra container gets its own service kernel, image, writable storage,
one process vCPU with four thread contexts, and a separate reply bank.
Its service kernel has one vCPU. The two servers cannot use each other's
stream pages. The second service starts independently. The startup wait
still tracks only the first peer, so clients must tolerate the second
listener taking longer. Process exit retires the associated service.
This does not return the memory bank or VMCS slots for reuse.

### Serve loopback while using two upstreams

Start with the two upstreams above. Supply a fourth image as the
`loopback-payload` build context. Set `LOOPBACK_EXECUTABLE` to its
packaged executable basename and `STREAM_TARGET_IPV4=0x7f000001`. Use
`CONTAINER_WAIT_FOR_PEER=1` or `CONTAINER_START_TOGETHER=1`, with no exec
request. Leave `PRIVATE_PAIR_COPY` and `CONTAINER_EXEC_AFTER_LISTEN` off.

Set the additional processes’ thread budgets with `SECOND_STREAM_THREADS`
and `LOOPBACK_THREADS`. Each defaults to four contexts on one vCPU.
The allocator packs their reply slots and helper contexts in launch order.
For example, `SECOND_STREAM_THREADS=3 LOOPBACK_THREADS=9` uses twelve reply
slots and ten helpers. With fork VMs the helpers are shared across processes.
The pool can exceed 61 threads, while each process still has at most 61
contexts including its leader. Each helper requires a distinct RPC endpoint. The combined grants must fit the manager’s handle space.
The build rejects configurations that exceed those limits.

Use `PRIMARY_FORK`, `PEER_FORK`, `SECOND_STREAM_FORK` and `LOOPBACK_FORK` to reserve child
VMs for the corresponding images. They default to zero. Each child uses
its own memory bank and inherits its container’s image and service. The
primary keeps its dedicated threads and exec slot. Its forked processes
share `PRIMARY_FORK_THREADS` additional thread contexts. By default each
child contributes the primary thread budget minus its dedicated leader,
up to the available RPC endpoint capacity. An explicit zero keeps each
child single-threaded.
The other containers share their thread budgets between each leader and
its children. A container cannot borrow workers or threads from another.

Workers inherit the application CPU mask by default. To override placement,
set `WORKER_CPU_MASKS` to one decimal bitmask per worker, in peer, second
stream, loopback, then primary order. Omit groups with no workers. For
example, with one peer worker and two primary workers, `2,4,4` assigns
the peer worker to core 1 and both primary workers to core 2. Each mask
must select at least one available core. Explicit masks address the first
32 CPUs. Omit them to use the full CPU grant discovered at boot.

A single-threaded subprocess can use `vfork` to launch another program
in a free worker VM. The parent waits for descriptor inheritance and
then for exec or exit. The child receives a private copy of the address
space, so writes before exec are invisible to the parent.

For example, `PEER_FORK=4 LOOPBACK_FORK=7` reserves eleven child VMs.
Each service needs descriptor tables for its own workers, so the largest
bank sets the table size. The diagnostic build also needs room for all
worker records on one report page. Include all reserved child memory
when sizing the machine, even if some children never start.

For a client with a writable cache, set `LOOPBACK_TMPFS_PATH=/cache`
and `LOOPBACK_TMPFS_MIB=16` to reserve 16 MiB of private file data.
The mount and `/tmp` use the same pool inside that client. Its pages
and quota are independent of the primary and both upstreams.

The manager parks the fourth process until the primary listens. Its
service kernel sees only the primary's loopback listener. The primary
can accept a request and keep one outgoing connection to each upstream
open. Each connection uses two pages, one writer per page. The loopback
connection has its own pages independent of the two upstream links. When the loopback client exits, its service
retires and the upstream services stay available.

### Two independent deployments

Set `PRIVATE_PAIR_COPY=1` with private networking, `PRIVATE_STREAM=1`,
`CONTAINER_EXEC_AFTER_LISTEN=1` and one vCPU per fork VM. Set
`PRIMARY_FORK=2` to give each server two independent fork VMs for its
entrypoint. The replica inherits the primary executable list and thread
budget. The clients can request their own fork VMs with `PEER_FORK=1`
and `SECOND_STREAM_FORK=1`.
Use the Redis payload as primary and package two Python clients as
`peer-payload` and `second-payload`. Set both client addresses to
`0x0a4e0003`, both peer ports to `6379` and both service-hosts files to
`10.78.0.2 redis`. Set the primary address to `0x0a4e0002`.
The manager launches a second instance from the same Redis image.
Each client has one private link to its own server. The first starts
after redis-cli succeeds, the second on its own server's listen signal.
Each client exit stops its own deployment.

On December 19, 2026, nested QEMU/KVM on the R640 ran this deployment
with the full published Redis image and two Python clients using the same
amd64 application filesystem. Each client resolved `redis` to the same
address and used port 6379. Both SETs of distinct values to the same key
were acknowledged before either GET. The first client checked its value
and exited 0. The monitor reclaimed that client and its server before the
second client checked its own value, exited 0 and triggered the last two
reclaims. The serial trace established the order independently of timing.

At `571d849`, an R640 QEMU boot ran four application VMs and four
service VMs. The manager ran `redis-cli ping` through native exec on
the first server. It exited zero. The clients wrote `a` and `b` to
`same-key` and checked 201 and 12,001 GETs respectively. Both exited
zero and the monitor reported reclaiming all four containers.

Both links carried traffic while both regions had two members. After
the first deployment was reclaimed, its region had zero members at
epoch 3 and its counters stayed fixed. Across 101 samples the surviving
region retained both members at epoch 1, and its two stream counters
advanced from 17,778 and 4,739 to 324,066 and 84,147. Both regions
ended with zero members at epoch 3.

To repeat, run `check_redis_client.py a set --reads 201` and
`check_redis_client.py b set --reads 12001` in the respective images.
Check live counts and link counters during the run since iteration counts
alone cannot guarantee teardown order.

### Earlier socket harness checks

In QEMU, two pairs of network and file services used identical addresses and port 6379.
The Python image client wrote different values under the same Redis key.
After the first pair exited, a fresh client read the second pair's own value
over its surviving grant. Linux provided the application syscalls for this
test. The guest-kernel socket ABI test also checks the payload byte counts
and peer addresses at both ends.

CREATE_CONTAINER returns an opaque 24-bit token in EAX. Only the resource
manager can use these tokens. Container operations combine their opcode
with the token in the low 24 bits of the CPUID leaf. Tokens never wrap or
repeat within a boot. Scheduling and memory grants still use eight-bit
handles, and the boot image still limits the number of provisioned VMs.

In this profile the manager uses ATTACH_SERVICE_VM with a container handle
and an unstarted service namespace. The monitor checks that both use the same
endpoint bank. STOP_CONTAINER requests retirement of every vCPU owned by that
container and returns the number still live. A stopping container rejects
new attachments and execs. Once stop returns zero the token expires and none of
those vCPUs can run again. The monitor returns cleared VMCS slots and scrubbed
high-memory banks to their pools. A private group can reuse its VM and
queue IDs with a fresh token after its endpoint mappings are withdrawn
and its RPC pages cleared. A shared stream becomes available again only
after both peers withdraw and the monitor scrubs its pages. Groups with
outstanding shared bindings keep their identities reserved.
An outstanding manager exec must finish before stopping its container.

The socket ABI was exercised under QEMU with two simultaneous deployment
pairs using identical addresses and port 6379. Both exchanged TCP data.
The second connection remained usable after the first pair exited. This test
drove the compiled network and file services directly.

A separate QEMU user-mode run exercised the x86-64 application binaries.
The image's Python Redis client resolved `redis` to `10.78.0.2`, wrote a
value with SET and read it back with GET from Redis 5.0.14. The client and
Redis had separate Linux network namespaces. Test adapters forwarded their
RESP bytes through the two compiled toy kernels using the socket ABI. Linux
supplied the application syscalls in this run.

On an R640, the private EFI image ran Redis and its Python client in separate
native containers. The resource manager observed the redis-cli health command
exit zero and resumed the Python VM. With 64 MiB banks, Python raised
MemoryError while importing the Redis client. With 128 MiB banks, the same
client resolved the service name, checked the SET acknowledgement, compared
the GET result with its expected value and exited zero. This bare-metal run covered one deployment.

For boot diagnostics, MONITOR_SERIAL=1 emits bounded COM1 records for manager
progress, peer VM exits and syscall numbers. The production target requires
MONITOR_SERIAL=0.

With PRIVATE_STREAM=1, an R640 diagnostic boot recorded two successful Redis
health execs. Between them the image's Python client completed SET/GET and
exited zero, and both its process VM and its network and file service retired. A preceding
boot completed the first health exec but produced no Python exit record within
150 seconds. The successful image added syscall and parking diagnostics, so the
two runs establish functionality but leave startup reliability unresolved.

Each container can listen on its own port. For a Redis primary and a MySQL
peer, build with `LINUX_LISTEN_PORT=6379` and `PEER_LISTEN_PORT=3306`.
Leaving `PEER_LISTEN_PORT` unset uses the primary port for both containers.
A database image that places its PID file and Unix socket under
`/var/run/mysqld` can set `PEER_RUNTIME_DIR=/var/run/mysqld`. Its private
service stores these entries in memory alongside its configured tmpfs.

### Choosing the startup order

When the primary is a client waiting for the peer, set
`WORKLOAD_NETWORK=private` and `CONTAINER_START_TOGETHER=1`. Omit
`container-exec.argv` and leave `CONTAINER_EXEC_AFTER_LISTEN=0`. The manager
starts both workloads after installing the grants. The client must retry
connections until the server listens. This mode still reserves the primary
exec slot and requires a packaged `LINUX_EXEC_CHILD`.

If the primary client needs a listening server on its first connection, use
`CONTAINER_WAIT_FOR_PEER=1` instead of `CONTAINER_START_TOGETHER=1`, with the
same private network and empty exec request. The manager parks the client
before starting the peer. Only the peer service gets the signal grant to
wake it, on the first successful listen by the peer's main process on
`PEER_LISTEN_PORT`. A server that never listens leaves the client parked.
Applications that need a protocol health check must still run one.

With the default startup order, only the primary service signals the
listener grant. The manager starts the peer after the health command
succeeds. The peer can listen on its own port without that grant.

The private primary and its exec process each default to a 128 MiB address
space. Set `PRIMARY_MEMORY_MIB` to an even number from 128 up to the
configured bank size to raise that ceiling. For example, a primary importing
many shared libraries can use `PRIMARY_MEMORY_MIB=512` with
`LINUX_PREFORK_MIB=768`. This changes how much of each process's own bank is
mapped. It does not allocate additional banks or change the peer's limit.

For larger processes, set both values to 1024 or 1280. Both profiles
fill the first page directory and leave no slot for the Node JIT alias.
The 1280 MiB profile places a second directory after the upper leaf tables
in the reserved final 2 MiB. The monitor maps it read-only.
The bank size includes the image, stacks and page tables. Increasing
it costs memory for each reserved worker bank, even for small children.
