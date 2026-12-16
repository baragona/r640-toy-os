# Ubuntu dynamic-linking workloads

The fixture extracts Ubuntu 24.04's amd64 grep and sed, their ELF interpreter
and their shared objects. The binaries are copied directly from the pinned
Ubuntu image. Build from the repository root:

```sh
stage=$(mktemp -d)
target=grep
docker buildx build --platform linux/amd64 --target "$target" --load \
  -t "toy-ubuntu:$target" -f workloads/ubuntu_binaries/Dockerfile workloads
skopeo copy "docker-daemon:toy-ubuntu:$target" "oci:$stage/image:latest"
python3 workloads/container_images/package_oci.py "$stage/image" "$stage/payload" --tag latest
docker buildx build --build-context linux-payload="$stage/payload" \
  --build-arg LINUX_EXECUTABLE=image-init --build-arg LINUX_DIAGNOSTIC=1 \
  --target test-image --output "type=local,dest=$stage/efi" .
```

Repeat with `target=sed` for sed. See the [OCI prerequisites](../container_images/oci.md).
Set the usual network build arguments for a physical R640.
Read the process output and exit status with `diagnostics/guest_status.py HOST`.

The OCI image contains the command, sample file and libraries at their guest paths.
The executable supplies its interpreter path in
`PT_INTERP`. The monitor maps both ELFs into the process and enters the
interpreter, passing the main program's headers and entry point and the
interpreter's base in the Linux auxiliary vector. Ubuntu's loader opens the
shared objects by pathname, maps their segments, resolves symbols and applies
relocations inside the guest. Private writable mappings have non-executable
backing. Executable file mappings are populated from the read-only package.

As with the other diskless demos, the build embeds the selected workload bytes
in the boot image. The normal build has an empty package and uses no Ubuntu
loader or libraries.

The grep fixture uses a PCRE2 lookbehind to extract `R640` from the kernel
guest's sample file. The sed fixture replaces `Python` with `Ubuntu` in that
file. Save the status report and run `python3 workloads/ubuntu_binaries/verify_ubuntu_binaries.py grep REPORT`
(or `sed REPORT`) to check exact stdout, stderr and process exit status. For
the negative control, remove the libpcre2 row from the staged payload's
`files.list`, rebuild the grep image and run the verifier with `missing-pcre2`.

Executable file mappings have per-page EPT permissions. While a page is
executable, its ordinary EPT mapping is read-only and its executable alias is
read/execute. Making it writable or unmapping it removes the executable alias.
Only a fresh private mapping from package bytes can publish it again. Mapping
changes run with peer vCPUs stopped. The monitor increments the EPT generation when a leaf
actually changes. Each vCPU remembers the generation seen on each physical
core. Its first entry there and each subsequent generation require INVEPT.

For the syscall benchmark, use `target=syscall-benchmark` in the same recipe. Ubuntu's mawk opens, reads, validates and closes
the same short file 20,000 times. Check stdout for 20000 and exit status 0.
`diagnostics/guest_status.py HOST --scheduler --sockets` reports first Linux entry
to process exit in milliseconds, plus kernel call counts. This excludes PXE
and firmware boot time.

On DV768M2 with the five-core pool, the original unconditional INVEPT build
finished in 3,629 and 3,618 ms. Tracking generations in physical-core-local
storage took 3,651 and 3,598 ms. An intermediate implementation kept the same
cache in migrating vCPU storage and took 4,267 and 4,254 ms. Each run used an
independent boot, the same Ubuntu executable, the original scheduler, and the
same diagnostic timer. All six validated 20,000 input lines, completed 40,000
kernel read calls (including EOF) and exited zero. These timings isolate the
generation change. The two final samples show no measurable throughput gain
on this workload.

With socket doorbells and idle-core MWAIT enabled together, the benchmark
finished in 8,440 ms with seven INVEPT instructions and 80,006 socket reply
doorbells. This measures a cost of immediately parking for short file RPCs.
An experiment delivering RAM-file completions on the kernel's next existing
VM exit took 11,007 ms and was discarded. The two-worker memcached test also
passed with parking enabled. A second client completed while the first client
was stalled, then the first received all 524,288 bytes. The idle diagnostics
count completed MWAIT instructions. They do not measure wall power.

### Short RPCs and idle-core wakeups on DV768M2

Each sample is a separate boot of the same five-core configuration with
conditional EPT invalidation. The timer runs from first Linux guest entry to
process exit. Ubuntu mawk ran the checked-in 20,000-iteration file workload.
All eight runs printed 20000 and exited zero.

| Scheduler | First run (ms) | Repeat (ms) | Socket reply doorbells (first / repeat) |
|---|---:|---:|---:|
| Original polling | 3,405 | 3,419 | Disabled |
| Park immediately | 8,441 | 8,429 | 80,006 / 80,006 |
| Spin up to 40 µs, then park | 7,529 | 7,904 | 69,704 / 74,377 |
| Same spin, service checks all RPC endpoints before yielding | 1,269 | 1,541 | 1 / 1 |

Boot order was immediate, polling, spin, spin, polling, immediate, then the
two runs with the kernel dispatch change. The last pair parked once each.
In the earlier dispatch loop, checking an unrelated empty RPC endpoint could
execute PAUSE and cause a VM exit before the kernel checked the next one.
These measurements include both ends of the RPC and scheduler time.

## Files

- [Dockerfile](Dockerfile): extracts Ubuntu grep, sed and mawk with their loader and libraries into scratch images.
- [verify_ubuntu_binaries.py](verify_ubuntu_binaries.py): check a `diagnostics/guest_status.py` report for an Ubuntu workload.
