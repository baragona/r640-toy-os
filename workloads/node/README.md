# Precompiled Node.js HTTP server

This demo embeds the published x86-64 static Node.js v22.23.5 executable
from [yao-pkg/pkg-fetch v3.6](https://github.com/yao-pkg/pkg-fetch/releases/tag/v3.6).
The payload Dockerfile checks the release asset's SHA-256. The monitor loads the
static PIE into the Linux process VM, where musl applies its relocations.
Node runs the script in `http.js` and reads
`/www/hello.txt` through the kernel sibling. The script listens on TCP 8080.

Build from the repository root. Use an output directory outside the build
context. Set TOY_IPV4 to the guest IPv4 address in network byte order.

```sh
stage=$(mktemp -d)
docker buildx build --platform linux/amd64 --load -t toy-node:http -f workloads/node/Dockerfile workloads
skopeo copy docker-daemon:toy-node:http "oci:$stage/image:latest"
python3 workloads/container_images/package_oci.py "$stage/image" "$stage/payload" --tag latest
docker buildx build --build-context linux-payload="$stage/payload" \
  --build-arg LINUX_EXECUTABLE=image-init --build-arg LINUX_MODE=jit \
  --build-arg TOY_IPV4=0xc0a801fd -o "type=local,dest=$stage/efi" .
cmp "$stage/payload/image-init" "$stage/efi/image-init"

```

After booting the EFI image, check the runtime version in the response headers,
the served file, a missing file, and two overlapping HTTP connections.

```sh
curl -i http://192.168.1.253:8080/hello.txt
python3 workloads/python/check_files.py 192.168.1.253 --overlap --node-version v22.23.5
```

The kernel sibling owns the bounded epoll, notification pipe and eventfd
tables. The monitor copies event records across the VM boundary. The Node
configuration sets the private heap address limit to 128 MiB, uses one V8 pool
worker and caps V8 old space at 12 MiB. This demo exercises the HTTP server
and its startup path. General Node packages, asynchronous signal delivery,
and native addons require separate compatibility work.

The [OCI image](../container_images/oci.md) supplies the executable, script, sample file, arguments and environment. The deployment opts into JIT memory with `LINUX_MODE=jit`.

For a quick payload test on the arm64 development VM, run
`sudo workloads/node/check_qemu.sh "$stage/payload/image-init"`. It starts QEMU user
mode as UID 65534 in a temporary filesystem and a private loopback network,
forces V8 to optimize a function, verifies its result and optimization status,
then checks the file, 404, runtime version and overlapping clients.
This path uses the host Linux syscall implementation.

On December 8, 2026, R640 DV768M2 booted the earlier JIT-disabled production image with diagnostics
disabled. Clients on the LAN and over WireGuard both passed the file, version,
404 and overlapping-client checks. The production EFI SHA-256 was
`6dc3e6f780499d4e049e848d77486c169605c7e8dc9d003596d6adabe0948166`.
Normal PXE configuration was restored and compared byte-for-byte with its
pre-test snapshot after the transfer.

The Node image supports a sparse V8 code reservation at 256 MiB with 2 MiB
of physical backing. V8's code permission request prepares writable,
non-executable staging pages there. An instruction-fetch EPT exit invokes
the monitor's publication operation. The monitor switches the sole guest PTE
to a read/execute EPT mapping of that page. A later write faults and switches
the PTE back to writable staging. Each switch revokes the previous EPT leaf before installing the new grant.
A released page has neither grant. Each logical processor invalidates its cached
EPT translations on the next entry after a generation change.
The monitor obtains exclusive control over the Linux VM’s translations and
waits for peer vCPUs to exit before switching mappings. VPID is disabled and
the PTEs are non-global, so re-entry discards stale guest translations. The monitor keeps
ordinary heap, anonymous data, stacks and other guests outside this path.

The dedicated diagnostic fixtures use the raw executable with built-in probe scripts. Export it with `docker buildx build --platform linux/amd64 -o type=local,dest=/tmp/r640-node -f workloads/node/Dockerfile workloads` and use `LINUX_EXECUTABLE=node` with that directory as the payload. These images run `jit_check.js` before starting the HTTP server.
The optimization intrinsics are enabled only for that check. The diagnostic
image on R640 DV768M2 reported `V8 optimized result: 42`; the HTTP checks
then passed over WireGuard and the LAN.

On December 8, 2026, the six-core diagnostic image on DV768M2 recorded
1,976 completed translation rendezvous with active peers. The main Linux
vCPU ran on all six cores, and the NIC vCPU remained on core zero.

The five-core production EFI image (SHA-256
`09ca55b703cf456982f1652c9023ce41a9d713beef4f44fcd9b62f0e2d459c61`)
then booted through a one-time PXE override. Node v22.23.5 served overlapping
file and 404 requests over the LAN and WireGuard. The diagnostic query was
silent between successful UDP pings. Native HTTP and the 1,400-byte UDP nonce
echo passed on the LAN. The same large echo timed out over WireGuard.
The original PXE configuration was restored after the transfer.

### Measuring JIT page flips

Build a `test-image` with the raw diagnostic payload described above, `LINUX_DIAGNOSTIC=1` and
`LINUX_MODE=jit-bench`. Once booted, run
`python3 workloads/node/measure_jit.py ADDRESS`. Each of three HTTP requests
forces V8 to optimize, execute and deoptimize a function 512 times. Every
iteration verifies optimized status, and the client verifies the checksum.
The monitor counts actual changes between writable and executable EPT leaves.
Initial allocation, revocation to absent, and retrying an already handled fault
do not count as flips. INVEPT is counted per logical processor. The reported
rate uses client-observed request time and machine-wide diagnostic counter
deltas, so run one benchmark client at a time.

To walk the live EPTs, also pass `--build-arg CHECK_GUEST_TABLES=1`.
The monitor walks each image before first entry, then walks the affected VM
after mmap, mprotect, munmap, brk, madvise and handled JIT faults while it
holds the translation rendezvous for the multivCPU Linux VM. Other Linux
roles have a single vCPU. An assertion failure halts the checking core before
the affected VM can resume. Read completed walks with
`python3 diagnostics/guest_status.py ADDRESS --jit`. The production build rejects
this option. The walker reads page tables in RAM; it cannot inspect a core's
translation cache.

On December 8, 2026, DV768M2 booted the production Node v22.23.5 image from
`3750799` and passed the file, 404 and overlapping HTTP tests. On the same
server the dynamically linked Ubuntu mawk ran its 20,000-iteration file
workload in 1.385 s, printed 20000 and exited zero.

| Node JIT run | HTTP seconds | RW→RX | RX→RW | Flips/s | INVEPT | Table walks during request |
|---|---:|---:|---:|---:|---:|---:|
| Counter only, 1 | 0.652 | 515 | 483 | 1,530 | 2,119 | 0 |
| Counter only, 2 | 0.637 | 518 | 482 | 1,571 | 2,124 | 0 |
| Counter only, 3 | 0.629 | 514 | 480 | 1,580 | 2,122 | 0 |
| Live checker, 1 | 35.352 | 521 | 485 | 28.5 | 2,176 | 29,709 |
| Live checker, 2 | 34.076 | 532 | 497 | 30.2 | 2,164 | 28,817 |

Each row verified the same checksum. The third consecutive request on the
checked boot timed out. The native diagnostic service was still reachable
and reported 60,467 completed walks, a V8 fatal `Check failed: 0 == ret`
and guest INT3 at RIP 0x221e80d. The address corresponds to the breakpoint
in this Node binary's fatal-error path. The underlying failed operation is
unknown. The main Linux vCPU visited all five cores on both boots.

A separate checked Ubuntu mawk boot printed 20000 and exited zero in 1.809 s.
It recorded 26 completed table walks, seven INVEPTs and no JIT flips.

## Files

- [Dockerfile](Dockerfile): scratch image with the pinned static Node.js executable, `http.js` and `hello.txt`.
- [http.js](http.js): HTTP server returning `/www/hello.txt` on port 8080; embedded into the EFI image.
- [jit_bench.js](jit_bench.js): diagnostic workload that repeatedly forces V8 to optimize and discard code.
- [jit_check.js](jit_check.js): diagnostic startup check that fails unless V8 runs optimized code.
- [measure_jit.py](measure_jit.py): host script timing jit-bench requests and hardware counter deltas.
- [check_qemu.sh](check_qemu.sh): run the Node image under QEMU in a temporary chroot (as root).
