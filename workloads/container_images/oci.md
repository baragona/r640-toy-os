# Package an OCI image

OCI is the preferred distribution format for containers and application VMs.
Keep the application filesystem, Entrypoint, Cmd, Env and WorkingDir in the
image. Keep network bindings, resource grants and startup order in deployment
configuration. The package retains the selected manifest, configuration and layers in
`oci/` with their original digests. The outer index can have a different tag.
`launch.json` records the effective command before script resolution, including
any deployment override. The EFI loader still consumes generated `files.list`
and `image-init` files. Only the retained OCI layers preserve the full metadata,
link targets and special files.

The importer indexes the disposable unpacked tree directly. It releases each
staged file as its bytes enter the loader package. Budget disk for the retained
OCI blobs and unpacked contents, plus space for the largest individual file.
The source layout can be mounted read-only. The bare-metal guests compile
the index and launch data.

The build exports `toy.efi` and one companion per distinct OCI image grant
(`toy.bin`, `peer.bin`, `second.bin` or `loopback.bin`). Place all emitted
companions together at the root of the EFI boot volume. Forks inherit their
parent's filesystem. The monitor opens each companion through the loaded image's device, reads it into reserved RAM,
and binds the files before leaving boot services. A missing file, wrong
length or invalid range stops boot. The volume must be trusted. A same-size
substitution is not authenticated. Network boot without an EFI filesystem
cannot supply the companion file yet. The initial executable and host tests still use embedded bytes.

## Deployment snapshots

Pass a replacement command to the importer with `--cmd` to retain the image
entrypoint. The embed step accepts deployment settings separately for each
imported package. For example, inside the build container run

```sh
IMAGE_LAUNCH_REQUEST=/tmp/peer-launch python3 workloads/embed_workload_files.py \
  /tmp/peer-payload /tmp/peer-files.rs image-init \
  --mount /checkout /app --working-directory /app --env-json /run/env.json
```

Use a trusted, stable read-only source tree. The entire tree, including
hidden files, goes into the private boot artifacts. The JSON file maps
environment names to string values. Keep secrets out of these inputs.
Each `--mount` shadows a disjoint image subtree for this build. Links retain
their guest targets. Mounting over the executable or through an image link
is unsupported. The mount is a snapshot with no host writeback. Rebuild
after changes. The source package and OCI blobs remain unchanged.

For offline validation, run `python3 workloads/container_images/file_payload.py PACKAGE OUTPUT`
on a package before applying deployment overrides. This emits one little-endian
u64 offset and u64 length per sorted manifest path, followed by the unique
file contents. Offsets are relative to the end of the records. The writer
verifies content digests. The monitor's `file_payload::bind_files` checks
ranges and lengths against the corresponding file index and borrows the
bytes in place. It assumes trusted boot storage and a matching index.
Use the build output for boot because deployment overlays can change
the index and byte layout.

The default EFI embeds the HTTP binary directly so it can build without
an importer. Keep raw binaries for probes that depend on
special VM roles, injected test material or instrumentation.

| Recipe | Deployment setting |
| --- | --- |
| [Static HTTP demo](../musl_http_server/) | Build the root Dockerfile target `musl-http` for port 8080 |
| [Ubuntu grep, sed and mawk](../ubuntu_binaries/README.md) | Default application profile |
| [CPython HTTP](../python/README.md) | `LINUX_MODE=threaded` |
| [Node HTTP](../node/README.md) | `LINUX_MODE=jit` for V8 code pages |
| [Standalone Bash, curl and in-memory SQLite](../server_binaries/README.md) | `LINUX_MODE=container` with diagnostic stdout |
| [nginx, HAProxy, Redis and memcached](../server_binaries/README.md) | `LINUX_MODE=container` |
| [Redis with an exec health check](redis_health_check.md) | Separate health-check command in the same image |

Use Python 3.11+, Skopeo and umoci in a disposable build environment. Start
with a trusted Linux/amd64 OCI layout directory or OCI archive. Keep the
output outside Git. Both image files and environment values end up in the EFI.

```sh
stage=$(mktemp -d)
tool=workloads/container_images/package_oci.py
python3 "$tool" /path/to/layout "$stage/payload" --tag latest
python3 "$tool" /path/to/peer.tar "$stage/peer" --tag latest
```

Omit the tag for an unambiguous image. Append `--cmd sh -c 'exit 42'` to
replace Cmd while keeping Entrypoint. The importer applies layers and
whiteouts, resolves the command using WorkingDir and PATH, and packages
regular files, directory names and readable aliases. Hard links share data.
It never runs the image during import. Allow scratch space for the selected
image and expanded filesystem.

Pass the result as a Docker build context. The same payload format works
for primary and peer containers. For a private two-container smoke test,
use the following flags with two packaged images.

```sh
docker buildx build --build-context linux-payload="$stage/payload" \
  --build-context peer-payload="$stage/peer" \
  --build-arg LINUX_MODE=container --build-arg LINUX_EXECUTABLE=image-init \
  --build-arg PEER_EXECUTABLE=image-init --build-arg WORKLOAD_NETWORK=private \
  --build-arg PEER_IPV4=0x0a000210 --build-arg CONTAINER_START_TOGETHER=1 \
  --target test-image -o type=local,dest="$stage/efi" .
```

The primary's reserved exec slot defaults to the packaged executable.
Set LINUX_EXEC_CHILD explicitly for a different helper. Service addresses
and resource grants remain deployment settings.

A single-threaded worker on one vCPU can also run an executable script
created in writable storage. The service reads up to 256 bytes for the
`#!` line. Its absolute interpreter path must name an executable granted
to that image. The interpreter opens the script by path, so a concurrent
edit can change the body it reads. Writable ELF files cannot be launched
through this lookup.

To package the static HTTP demo as a standalone application VM, run from
the repository root with a fresh staging directory.

```sh
stage=$(mktemp -d)
docker buildx build --platform linux/amd64 --target musl-http --load -t toy-http:local .
skopeo copy docker-daemon:toy-http:local "oci:$stage/image:latest"
python3 workloads/container_images/package_oci.py "$stage/image" "$stage/payload" --tag latest
docker buildx build --build-context linux-payload="$stage/payload" \
  --build-arg LINUX_MODE=container --build-arg LINUX_EXECUTABLE=image-init \
  --target production -o type=local,dest="$stage/efi" .
```

`EVENT_DESCRIPTORS` sets the per-process range for epoll, eventfd, pipes
and local sockets. Each service defaults to enough objects for the parent
and every process in the largest fork grant to fill that range independently.
For example, 48 descriptors with 12 fork VMs reserves 624 objects per service.
Set `EVENT_OBJECTS` to share a smaller pool or reserve extra objects for
pending connections and descriptor transfers. `LOCAL_STREAM_BUFFERS` and
`PIPE_BUFFERS` budget the backing queues separately.

For a writable directory in the primary container, set
`WORKLOAD_TMPFS_PATH=/data`. Its metadata shares the service stack.
By default the mount requests one file entry per 4 KiB of data quota,
with a minimum of 192 base entries. Large stacks hold two file entries per
base entry. The automatic request fits the largest metadata tier that leaves
space for the largest data quota in the shared service layout. For example,
a 1 GiB mount with a 512 MiB metadata tier can store 196,608 file entries.
Empty files consume entries without using payload blocks.
Check both free entries and free blocks with `statfs` when diagnosing ENOSPC.

`WORKLOAD_TMPFS_SLOTS` overrides the base count (minimum 32).
`WORKLOAD_TMPFS_DIRS` sets the directory count including the mount point
(minimum 16, default half the base count). Extra directories each cost one
additional base entry in the stack estimate. Use the same suffixes with
`PEER_` and `LOOPBACK_` for other mounts. The service uses 16-bit IDs for
simultaneously open file descriptions. Stored files and directories use
independent indices and can exceed 65,535 entries.

`WORKLOAD_TMPFS_PATH_BYTES` reserves 112 to
256 bytes per full directory path (default 112). File paths reserve 256
bytes. Longer directory paths increase metadata storage even for
unused slots. The largest mount determines the stack reservation for each
service VM. Up to 192, 384, 768 and 1,024 base files require 1, 2, 4 and 8 MiB
respectively. Wide socket buffers or paths longer than 112 bytes require at
least 2 MiB.
Each large service gets a private guarded stack even without a mounted filesystem.
Set the separate data quota with `WORKLOAD_TMPFS_MIB`. The two service page
directories cover 2 GiB. Budget for the first 4 MiB, service stack, two index
words per 4 KiB data block, a guard page and the service ELF's read-only
data. The linker places the image metadata above the writable allocation.
The monitor reserves pages for each service independently and enforces
read-only access through EPT. Only the writable filesystem portion is
eligible for sharing with clients.

This is build-time import. The file service uses `symlinks.json` to report
the original target bytes for `readlink`, return link information for
`lstat` and directory listings, and reject `O_NOFOLLOW` on a final link.
Dangling and cyclic names remain visible to these operations. The service
walks image links at request time for absolute and working-directory lookups,
following up to 40 links before reporting ELOOP. Writable mounts keep their
own traversal rules. The package still includes resolved aliases for the
loader and lookups outside this request path. The guest uses one identity.
OCI User, device nodes, volumes and runtime hooks
are unsupported. Commands must resolve to an x86-64 ELF or a script with
an absolute interpreter. The guest kernel's syscall coverage, launch argument limits
and available memory still determine whether a packaged program runs.

### Private buffer allocation

Private anonymous read/write buffers smaller than 2 MiB require backing
up front. Larger buffers can fall back to demand paging. Touching an
unbacked page after the grant runs out can terminate the process.
Explicit PROT_NONE reservations still defer allocation.

### Shared file capacity

`SHARED_MEMORY_PAGES` sizes the mapping window in each process. The default
fills one 2 MiB page table below the image. Larger windows use whole page
tables from the top of the process memory budget. Leave space for the
executable, private heap and supervisor mappings.
Mounted tmpfs files support shared mappings and private snapshots by
default. Each service reserves up to one mapping window, bounded by the
space for reference counts and half the smallest mounted tmpfs so a
snapshot and its source can coexist. Without a mounted tmpfs the default
reservation is zero. `SHARED_FILE_PAGES` overrides the reservation.
The backing can be larger than one window when several processes map
different files. Leave room in the tmpfs for ordinary files as well.

The monitor uses native-width indexes for anonymous frames and file
aliases. `SHARED_ANON_FRAMES` defaults to one full window per page pool.
File alias reference counts use four bytes per file page. The monitor
maps their pages read-only in the service between the socket and stream
pages. Larger file pools consume space in that window independently of
the socket payload size.
