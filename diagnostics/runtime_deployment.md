# Runtime deployment acceptance test

This is the completion criterion for **Boot once**. The private QEMU base can launch concurrent containers with independent image filesystems.
Other deployments still bundle workload data.

1. Build a single base image without an application, application filesystem,
   deployment configuration or access to an OCI registry. Record its digest
   and boot it once. Keep the same monitor and resource manager running
   throughout the test.
2. Choose two different OCI images after boot. Import by digest, reject a
   corrupted layer without consuming a grant, and launch the first image.
   Supply the command, environment, working directory, mounts, service names,
   network grants, ports and budgets in the runtime request. Launch the
   default HTTP demo through this same interface.
3. Run two deployments with identical internal names and ports. Check that
   writes and lookups stay local. Stop one with a pending request and a
   parked vCPU. The survivor must continue serving its own data.
   Launch at least three containers from one digest using ordinary run
   requests. Share the immutable image bytes. Give each launch a separate
   writable layer, network grant and storage budget. Write different data to
   the same path in each, including a copy of an image file. Fill one
   container's quota and confirm the others can still write. Recreate it
   and check that the original image file is intact and temporary files
   are gone. Repeat with a shared network and verify the same isolation.
4. Reuse the released capacity for the other image. Repeat beyond the
   number of simultaneously available VM identities. Check that old handles
   fail, stale notifications cannot wake a new occupant, and a new occupant
   sees no previous memory, descriptors, requests or writable files.
   Verify page pool, VMCS, vCPU, endpoint and queue availability returns
   to baseline after the final stop.
5. Verify the boot identity and base image digest are unchanged. Exercise
   run, ps, inspect, logs and stop without a build tool on the control path.

## Removal checklist

Remove each superseded path as its callers migrate. Check Docker stages,
hardware and QEMU launchers, demos, benchmarks, test fixtures and docs.

- Replace generated workload Rust, embedded application binaries, and
  pre-boot workload file binding with runtime image import and indexing.
- Replace per-program launch generators and compiled deployment settings
  with one request decoder. Remove build arguments for workload selection,
  budgets, network identity, topology and launch order.
- Delete PRIVATE_PAIR_COPY and PAIR_COPY across packaging, resource
  management, RPC mappings and networking. Repeated launches of a digest
  must require no replica-specific code. Remove build-time tmpfs sizing and
  the dependency of writable storage isolation on WORKLOAD_NETWORK.
- Remove compile-time deployment fallback branches and their tests. Carry
  their behavior checks forward against the runtime interface. A missing
  request leaves an idle base system.
- Keep compilation of the trusted base and its hardware interfaces separate
  from deployment. No demo or diagnostic should require a workload-specific
  monitor rebuild.

## Prove the old path is gone

Before declaring the migration complete, build from a clean checkout with
the workload directory absent from the base build context. Boot with only
the base artifact on the boot medium. Verify that no application starts
until a request arrives. Run the HTTP demo and a multi-container deployment
against that same boot from a client without a compiler or Docker daemon.
Stop them, restart the base without requests and verify it stays idle.

Review the entire tracked tree, including test-only builds, for these
current entry points and their replacements.

| Current dependency | Removal criterion |
| --- | --- |
| Dockerfile and guest_build/build_guests.sh | No application arguments, generated application sources or per-peer service builds |
| workloads/embed_workload_files.py and workloads/launch_programs.py | No build-time launch generator or program selection, including default demos |
| abi/launch_config.rs and monitor/scheduler/domain_layout.rs | No compiled deployment settings or embedded application executables |
| Boot media and launch scripts | No automatic discovery of files.list, image-init or companion data at boot |
| Monitor tests, diagnostics and workload guides | Fixtures exercise runtime requests and all examples use the same deployment interface |

A base build may still embed the guest kernel and other trusted components.
A client may prepare OCI data offline. Neither operation may select which
applications the running system starts.

## Runtime templates

Use the same runtime launch request for an image digest or an immutable
template handle with a generation. Freeze a ready domain by explicit request.
Reserve the complete budget and fresh grants before publishing a clone.
Return a capacity error if the clean pool is empty. Charge scrubbing to
teardown and return resources to the pool only after fencing and clearing
them. See the [clone acceptance test](container_clone.md).

## QEMU request channel

For a private x86-64 QEMU test, give the machine a fresh owner-only 2 GiB
RAM file with `-m 2G -object memory-backend-file,id=mem,mem-path=ram,share=on,size=2G -numa node,memdev=mem`.
Capture COM1 in a fresh `serial.log` with monitor serial diagnostics enabled.
Keep both files on the trusted host. Access to the RAM file gives full
control over the VM. Never expose the file or use a log from another boot.

Once the manager announces its control ring, run
`python3 diagnostics/qemu_control.py ram serial.log request.json layout`
on that host with a [launch request](container_clone.md) and an OCI
layout. A message contains the little-endian u64 JSON length, JSON and
the original OCI frame. The client streams it through a one-page ring.
Each fragment carries a little-endian u64 byte offset and total message
size, then up to 4,060 bytes. Offset zero replaces an unfinished upload.
The manager accepts only contiguous bytes with an unchanged total.
It replies with code 8 after each intermediate fragment and dispatches
only the complete message. The client holds the RAM file lock throughout.
The manager currently reserves 128 KiB for the assembled message and
unpacking scratch together. Oversized messages fail on the first fragment.

A verified reply only confirms receipt, request decoding and verification
of the manifest, configuration and compressed layer digests, plus
encoding the command, unpacking the layers, checking their diff IDs and
resolving the executable through the merged directory. The command,
directory and payload must fit in the unused receive window. The manager
uses the launch memory budget to bound expansion. Staging ends with the
request. Verification does not claim reservation, execution or cloning.
Boots with a bundled application only return `verified` for an accepted import. Large images still need streaming into
storage sized by the import budget.

On an isolated QEMU/KVM boot on the R640, the running manager verified a
12,471-byte request carrying the amd64 musl HTTP OCI image. It rejected a
five-byte request and a changed final layer byte, then verified the intact
request and 260 consecutive repeats across wake-byte rollover. The private
network boot already had its own workloads. This covers the control channel
and blob verification only.

A subsequent R640 QEMU/KVM run exercised staging on the same HTTP image.
Keeping the 128 KiB snapshot on the manager stack caused an EPT fault.
With the snapshot in private BSS the manager accepted the original image,
rejected a rehashed config naming a missing executable, accepted the
original, rejected a one-page expansion budget, then staged 260 more
requests across counter rollover. No process started from these requests.

The manager now compacts the command, working directory, directory index,
payload and absolute executable path into a length-prefixed snapshot.
The manager-only `STAGE_IMAGE` call copies it into monitor scratch, checks
the directory and executable extent there and decodes the exec packet.
Only then does the host receive `verified`. The scratch holds the most recent
handoff until the next staging attempt. No live VM may borrow it. The
launch limits travel with the snapshot.

On the R640 under QEMU/KVM the monitor reported a 9,535-byte snapshot
with a 9,272-byte executable, matching the HTTP image. After the first
submission, 130 alternating pairs of damaged and intact frames produced
130 invalid-image replies and 130 more staging records. No damaged frame
reached the monitor.

## First post-boot HTTP launch

Build the base with no application context or executable argument. Build
the HTTP OCI image separately. Use a fresh output directory for each.

```sh
docker buildx build --target test-image --build-arg WORKLOAD_NETWORK=private \
  --build-arg MONITOR_SERIAL=1 -o type=local,dest=base .
docker buildx build --platform linux/amd64 --target musl-http \
  --provenance=false -o type=oci,dest=http.tar .
mkdir layout
tar -xf http.tar -C layout
```

Boot only `base/toy.efi` as described above. Wait for `toy control-v3` and
check that there are no `toy created` records. Put the selected amd64
manifest digest from the layout in `request.json` in place of the placeholder.

```json
{"source":{"run":"sha256:<manifest hex>"},"network":{"ipv4":"10.0.2.15","listen_port":8080},"budget":{"memory_pages":32768,"writable_pages":32,"vcpus":1}}
```

```sh
python3 diagnostics/qemu_control.py ram serial.log request.json layout
python3 diagnostics/qemu_http.py ram serial.log 10.0.2.15 8080
```

Require `started TOKEN` and then HTTP 200 with `Hello from the static Linux HTTP server.`
The HTTP client owns the unused Ethernet peer on this isolated boot. Never
run it on a paired link. It checks the IPv4 and TCP checksums and validates
overlapping retransmissions before assembling the response.

The R640 QEMU/KVM test used base SHA-256
`8e4ba35c58e86a291daa122c955253dceeab92280a77d9f3fbdd805a36a93960`.
Neither the 9,272-byte ELF nor the response string was present in the EFI.
A 4,096-page launch was rejected and reclaimed. On the same boot the
32,768-page launch created the application and its service, then returned
HTTP 200 and the expected 41-byte body. A separate run confirmed that a
second launch was rejected while the first continued to answer.

Each application currently gets one vCPU, a root working
directory and enough memory for the configured address space. It loads the
ELF and arguments. The monitor resolves PT_INTERP and its symlinks within
the same staged image and copies the loader before releasing the staging
buffer. The monitor retains the checked directory and payload until private
service retirement. The service receives the directory in a private workspace
outside the tmpfs grant. It assigns regular file IDs in the same order used
for monitor reads and mappings. End-to-end shared library loading still
needs a dynamic workload. The gateway and pool capacity remain build settings.
The monitor rejects requests exceeding the private file pool. Each service
limits tmpfs data to the accepted writable page budget (up to 1024 pages).
The optional budget.writable_files limits live temporary file inodes,
including unlinked open files. It defaults to the runtime file capacity
(1024 with the default descriptor budget). Zero grants no file creation.
Metadata and
allocator links are separate. Cloning remains open.

## Stop and reuse

The v3 ring header is 20 bytes. Byte 3 records the accepted wake generation
so a long-running stop can park until a vCPU retires. The manager publishes
the returned u32 token at offset 16 before completing the request. A token
identifies one launch on the current boot. Keep the RAM file and serial log
paired with that boot.

After the HTTP client exits, use the decimal token from `started TOKEN` with
`python3 diagnostics/qemu_control.py ram serial.log --stop TOKEN`.
The client sends a length-prefixed `{"stop":TOKEN}` without image bytes.
Only `stopped` confirms reclamation. A later stop with that token returns
`unknown container`. A replacement receives a fresh token.

On a fresh private base boot, exercise the same lifecycle repeatedly with
the original HTTP layout and request above. The final argument includes
the newline in the expected response body.

```bash
python3 diagnostics/qemu_restart.py ram serial.log request.json layout \
  10.0.2.15 8080 $'Hello from the static Linux HTTP server.\n' --count 300
```

R640 QEMU/KVM result for base SHA-256
`4f9b019202ac4dd8658a54352ff079cc2847766535b1351f9e06c1001b20806f`
was 300 distinct starts, 300 successful HTTP exchanges and 300 matching
reclamation records in one boot. All 300 duplicate stops and 299 stops
using the previous token after replacement were rejected. This exercises
sequential reuse of one namespace. The concurrent test below checks separate links. Overlapping service names still need separate evidence.

## Alternate runtime filesystems

Use two OCI layouts whose HTTP servers read different bytes at the same
path. Supply each expected body exactly, including its final newline.
Repeat `--also` to cycle through more deployments.

```bash
python3 diagnostics/qemu_restart.py ram serial.log first/request first \
  10.0.2.15 8080 $'first\n' --also fresh/request fresh $'fresh\n' --count 72
```

R640 QEMU/KVM base SHA-256
`e14bb35247d43ebd49a48c9380a3bfce52a9314af1ced26dcab00c2b542faa40`
passed 72 alternating launches, HTTP body checks and stops on one boot.
Both diagnostic images contained the same static executable (SHA-256
`72c244fba2f9374471e92fdc0a27c52a1fd56bcd09a74a82c754093a4568c9ef`).
It opened `/message`, a relative symlink to `files/body`, on each request.
Only the image file supplied the expected six bytes. The monitor tests
separately check private mmap, reads after staging is cleared and reuse
of the same file ID. The retained directory plus payload still has a 128 KiB capacity.
Larger images need budgeted storage in the guest and monitor.

## Concurrent runtime launches

The private base reserves its two base pairs, then provisions extra
process and service pairs while firmware can supply both a page pool
and service storage. Only backed pairs receive schedule, namespace, RPC
and page pool rights. CPU count controls execution independently.
Schedule and namespace selectors use 15 bits, including the schedule
packed into CREATE_VM. The monitor still reserves static VM metadata.
Firmware allocates RAM leaf tables when it provisions a VM at boot.
RUNTIME_EPT_LEAF_MIB budgets the two static file alias views per extra
pair. The default 64 MiB covers 128 extra pairs with 128 MiB address
spaces. Other VM metadata and guest RAM cost additional memory.
Increasing RAM after boot does not grow those tables.

Each private link can specify one TCP listener with `network.listen_port`
(1 through 65535). The application must bind that port. The grant does
not rewrite its command or translate port numbers. Omitting the port
retains the base image's listener default. The concurrent HTTP probe
uses each request's port when present, falling back to its port argument.

The manager leases a free pair by its RPC endpoint range, tracks its
token and IPv4 grant, and releases both on stop. Omit `network` for local
I/O only. With `network.ipv4` the service uses the requested address on an
isolated link with a derived locally administered MAC. The QEMU host can
drive the unused end of that link. This does not publish a port on the
host. Shared-address port grants, explicit MAC grants and connecting
these deployments to each other remain open.

On a fresh boot, give each image from the alternating test a different
`network.ipv4` value. All servers listen on the same port. Repeat the `--image` group for
each additional launch, using a fresh address even for the same digest.

```bash
python3 diagnostics/qemu_concurrent.py ram serial.log 8080 \
  --image first/request first $'first\n' --image fresh/request fresh $'fresh\n'
```

R640 QEMU/KVM, December 20. With identical five-CPU EFI image
`b614031146e19fdf53b125b3cdf0882386ff2543d49bb03a345bdd8eaa21ff11`,
1 GiB admitted six simultaneous offline containers and 2 GiB admitted
fourteen. Each boot rejected the next launch, admitted a replacement
after stop and rejected the stale token. The 2 GiB boot also served seven
simultaneous HTTP containers with independent Ethernet pages.

Earlier R640 QEMU/KVM result, December 20. The five-CPU base
`10eaf78a6b6b5ea9bbc7ee54fe402a6545316e4e056a9c6614b7d02c4b215000`
served five HTTP containers on port 8080 at once. Four used the same
digest. The probe checked all ten Ethernet pages were distinct, replaced
one container, rejected the stale token and checked each survivor. Five
offline launches then ran without Ethernet grants. On the same boot,
five syscall probes exited zero. A sixth launch was rejected until
capacity was returned. Two further launches tested a full-width signal
mask through the monitor. All 18 leases were reclaimed.

On December 20, QEMU booted base SHA-256
`9f05b529c542739fb6dd60d2b7ce3b1ee51575d72d8133e810de73f1e2408722`.
Both containers served distinct files on port 8080 at 10.0.2.25 and
10.0.2.35. The manager rejected a duplicate address while the other pair
was free. After replacement at the same address, the stale stop failed
and the surviving server still returned its own file. Two further
simultaneous launches omitted `network` and published no Ethernet pages.
All five accepted launches were reclaimed on that boot.

## Writable file budgets

On December 20, QEMU booted base SHA-256
`8f58a0233f27f2ea399b17f01fd7058fb1fca1b4963313009fde3467c01acbf7`.
Two concurrent HTTP probes opened the same path `/tmp/data` with create
and truncate. Each returned its expected HTTP body only after filling its
own allowance in 512-byte writes and getting ENOSPC on the next byte.
One requested a single 4 KiB page and the other requested two. Replacement
and survivor checks passed. The same boot rejected 129 pages, reclaimed
that reservation, then accepted and reclaimed 128 pages.

The private base now reserves 4 MiB per service for file contents. Lower
budgets limit allocations within that pool. They do not reduce the RAM
reservation. Larger database workloads still need a scalable backing pool.

## Cold HTTP launch observation

On December 21, QEMU/KVM booted base SHA-256
`6cb30949029fad9b9e7baff8559ce6b56397606bdf4ff3ea03f20fe8b8fc3191`
with 2 GiB and detected all 40 virtual CPUs. QEMU shared eight host CPU
threads. The concurrent probe timed one cold launch with the host monotonic
clock. It observed the start acknowledgement after 173.3 ms and verified
the first complete HTTP response after 446.7 ms. This includes client
preparation, image transfer, polling and scheduling. Neither timestamp
identifies first user entry or accept. This single sample cannot establish
a percentile or measure cloning.

Seven HTTP servers ran together, followed by ten offline containers.
Replacement, stale stop, duplicate address and survivor checks passed.
The same boot rejected grants for 1025 files and 1025 pages separately,
then accepted 1024 files and 1024 pages together. The monitor reported
22 reclamations including rejected reservations.
