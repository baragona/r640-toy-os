# Static Linux workloads

Run `workloads/server_binaries/fetch_server_binaries.sh /tmp/toy-payloads` with Python 3, curl, sha256sum and UPX on
the build host. The script verifies the published x86-64 ELF payloads before
installing them. SQLite is distributed UPX-packed and unpacked before boot
so its startup needs no executable anonymous mappings.

### OCI workloads

Use the [OCI importer](../container_images/oci.md) for nginx, HAProxy,
Redis, memcached, curl, Bash and SQLite. After fetching the verified binaries, run from the
repository root. Change the target and address for each workload. The nginx
image includes the transfer fixture and writes its PID in the container's
temporary directory.

```sh
stage=$(mktemp -d)
target=nginx
diagnostic=0
output=production
address=192.168.1.9
ip=$(python3 -c 'import ipaddress,sys; print(hex(int(ipaddress.IPv4Address(sys.argv[1]))))' "$address")
docker buildx build --platform linux/amd64 --target "$target" --load \
  --build-context binaries=/tmp/toy-payloads -t "toy-server:$target" workloads/server_binaries
skopeo copy "docker-daemon:toy-server:$target" "oci:$stage/image:latest"
case "$target" in
  bash|sqlite3|curl) diagnostic=1; output=test-image; set -- ;;
  redis) set -- --cmd --bind "$address" ;;
  memcached) set -- --cmd -l "$address" -t 1 ;;
  *) set -- ;;
esac
python3 workloads/container_images/package_oci.py "$stage/image" "$stage/payload" --tag latest "$@"
docker buildx build --target "$output" --build-context linux-payload="$stage/payload" \
  --build-arg LINUX_EXECUTABLE=image-init --build-arg LINUX_MODE=container \
  --build-arg LINUX_DIAGNOSTIC="$diagnostic" --build-arg TOY_IPV4="$ip" --build-arg LINUX_BIND="$address" -o "type=local,dest=$stage/efi" .
```

### Standalone command checks

Use `target=sqlite3`, `target=bash` or `target=curl` above. These images carry their own
command and print the result to diagnostic stdout. The hardware results
below predate the OCI conversion.

On DV768M2, the published SQLite CLI created a table, inserted 6 and 7,
rolled back an insertion of 100, and selected the product of the minimum
and maximum. The toy OS diagnostic report showed stdout `42\n` and exit
status 0. SQLite also reported that the optional per-user startup file
could not be located. The database is in memory.

    python3 diagnostics/guest_status.py "$address"

On the same R640, the pinned nginx 1.31.6 binary served an HTTP 200 with
the body `nginx on toy OS` over the LAN address on port 8080. The Bash image
ran a loop in Bash 5.3.9, printed `bash 5.3.9(1)-release sum=13`, and
exited with status 0. This Bash check exercises the standalone interpreter.

The static curl binary on DV768M2 made consecutive HTTP/1.0 HEAD requests to
`http://1.1.1.1/` and `http://1.0.0.1/`. It printed the remote IPv4 address
and HTTP 301 for each and exited with status 0. This test uses the guest's
IPv4 gateway. DNS and TLS require separate checks.

### SSH to the Bash VM

Build with `LINUX_EXECUTABLE=dropbearmulti`. Alongside the published
`dropbearmulti` and `bash` binaries, put the client's **public** SSH key in
`authorized_keys` in the build context. Keep the private key on the client.
Dropbear generates its host key in guest RAM, so verify the new host
fingerprint on each boot. Its inetd-mode process serves one connection.

Dropbear listens on TCP 8080. OpenSSH's `-W` requests the one allowed
forwarding destination, a kernel-managed byte stream to the sibling Bash
VM's stdin and stdout. The address below names that internal stream.
For example, with the guest LAN address in `R640` and a verified host key:

    printf '%s\n' 'printf "%s %d\n" "$BASH_VERSION" "$((19*3))"' 'exit' |
      ssh -T -o BatchMode=yes -o IdentitiesOnly=yes -o HostKeyAlgorithms=ssh-ed25519 \
        -i "$identity" -p 8080 -W 127.0.0.1:8081 "toy@$R640"

On DV768M2 the public-key login succeeded and the client received its fresh
test nonce followed by `5.3.9(1)-release 57`. Dropbear and Bash each have
a private EPT and syscall RPC endpoint. This interface supports shell scripts
and line-oriented commands. PTY allocation and SSH exec channels are
currently unsupported.

Both VMs trust the same kernel guest for syscall handling and stream routing.
An authenticated SSH session can send commands directly to Bash by design.
Separate EPTs protect private memory, while the shared kernel remains part of
both trust domains. Only the main Linux VM participates in its translation
rendezvous. The shell has one vCPU. Diagnostic images expose Linux syscall
arguments and memory statistics to the kernel guest. Use the production
Docker target for tenant images; it requires diagnostics to be disabled.

### Redis

Use `target=redis` with the guest’s LAN address. The startup arguments select port 8080, an 8 MiB Redis
data limit, and in-memory operation with snapshots and AOF disabled.

    python3 workloads/server_binaries/check_server.py redis "$R640"

On DV768M2, Redis 6.2.5 started its three background workers in a 64 MiB
guest. A LAN client received PONG, stored a key, and read its exact value
back on the same connection. The packaged jemalloc logged that its optional
allocator background thread could not start because the static binary could
not resolve pthread_create with RTLD_NEXT. The Redis workers ran independently.

The allocator reserves private anonymous pages and commits portions with
MAP_FIXED. The monitor accepts replacements only inside an existing private
anonymous mapping, checks the entire range before changing it, and zeros
the replacement pages. A range containing an unmapped page returns ENOMEM.

### HAProxy transfer fixture

The pinned HAProxy 3.3.6 ELF has no interpreter or shared-library dependency.
The test configuration listens on port 8080 and uses the nginx upstream at
192.168.1.9:8080. Use `target=nginx
diagnostic=0` for the upstream and `target=haproxy` for the proxy, each with its own address. Both machines must be able to reach each other over IPv4.

    python3 workloads/server_binaries/check_transfer.py 192.168.1.9
    python3 workloads/server_binaries/check_transfer.py 192.168.1.253

The client sets a small receive window before connecting, reads 65,536 bytes,
pauses for two seconds and verifies the entire 131,072-byte file against an
independently generated SHA-256. The direct nginx test passed on DV758M2
with digest `24d98187632642b864816e74af2a632fd3280189b235c3575927c8a32795fc43`.

On December 8, 2026, the same client fetched the file through HAProxy on
DV768M2 (192.168.1.253), with nginx on DV758M2 (192.168.1.9) as its upstream.
The transfer resumed after the halfway pause and matched the direct nginx digest.

### File-backed SQLite recovery

Build the test image with `LINUX_EXECUTABLE=sqlite3`, `LINUX_MODE=sqlite-file`
and `LINUX_DIAGNOSTIC=1`. Each of three process images starts the same static
SQLite CLI with private RAM and a new register state. The service retains
`/tmp/db` and `/tmp/db-journal` in the same private tmpfs. The current
diagnostic interrupts a changed overwrite of a write-locked file. It
does not parse the journal. The following result predates this change.

On DV768M2 the first process committed the value 17. The second opened the
database, read 17, began a transaction, updated it to 99 and forced dirty
pages out of SQLite's small cache. The test interrupts that writer only
after an existing database page has changed with a hot rollback journal
present. The kernel drops the writer's open descriptors and record locks
while keeping the files. A third process then opens the database with the
ordinary SQLite Unix VFS and runs an integrity check. Its observed output:

    committed=17
    fresh=17
    recovered=17 count=12
    ok

Read the output with `python3 diagnostics/guest_status.py "$R640" --files --threads`.
This verifies process interruption and rollback while the RAM filesystem
stays powered. Rebooting the machine discards both files.

### Additional hardware test images

Use the pinned amd64 binaries from `fetch_server_binaries.sh`. Build with the target's normal
`TOY_IPV4`, `TOY_GATEWAY` and `LINUX_BIND` settings. The observations below
can be collected from a diagnostic image built with `LINUX_DIAGNOSTIC=1`.

| Executable | Mode | How to check the workload |
|---|---|---|
| `memcached` | OCI target with `-t 1`, then `-t 2` | Run `python3 workloads/server_binaries/check_memcached.py HOST` for each image. Client B must finish while A's receive queue is stalled, then A must receive all sixteen 32 KiB values. |
| `sqlite3` | `sqlite-contention` | Read `diagnostics/guest_status.py HOST --files --threads`. The reader must print `before=17`, report a locked database (SQLite code 5), then print `committed=42` and `ok` from the same process. |
| `openssl` | `tls-server` | Boot on 192.168.1.9. The published OpenSSL CLI serves the 128 KiB fixture on port 8080 using `s_server -WWW`. |
| `openssl` | `tls-client`, then `tls-client-wrong` | Boot on the other R640. Run `python3 workloads/server_binaries/check_tls.py HOST` for the first image and repeat with `--wrong-hostname` for the second. |

Generate the TLS material with `workloads/server_binaries/make_tls_fixture.sh NEW_DIRECTORY`.
Pass `--secret id=tls_identity,src=NEW_DIRECTORY/identity.pem` to the server
Docker build and `--secret id=tls_ca,src=NEW_DIRECTORY/ca.pem` to both client
builds. The server image contains its temporary private key. Keep that image
local. Generate a new fixture for a later run when the certificate expires.

DV768M2 ran the contention image on December 8, 2026. The same reader CLI
printed `before=17`, `committed=42` and `ok`. Its stderr reported
`Runtime error near line 2: database is locked (5)`. SQLite batch mode
returned status 1 because the first write attempt failed as intended. The
writer was still holding the transaction when the lock manager rejected that
attempt. Interrupting it removed only its own file handles and locks.

With one memcached worker on DV768M2, the stalled socket held 4,096 unread
bytes. The second connection completed its set/get before the first resumed.
The client then verified all 524,288 bytes across sixteen values. This workload
exercises memcached's batched sendmsg calls and Linux partial writes.

OpenSSL 4.0.3 ran at both ends of the LAN on December 8, 2026. The client on
DV768M2 trusted the generated CA and verified the name `r640.test` on DV758M2.
The checker matched the HTTP header and all 131,072 plaintext bytes and the
client exited 0. A second client boot used the same CA and the name
`wrong.test`. It reported OpenSSL verification error 62 (hostname mismatch),
wrote zero bytes to stdout and exited 1.

The two-worker image passed the same test on DV768M2 with 4,096 bytes queued
and 524,288 bytes verified. Memcached itself reported `STAT threads 2` over
the second connection while the first was paused. Pass `--workers 1` or
`--workers 2` to the checker to enforce the expected runtime setting.

## Files

- [fetch_server_binaries.sh](fetch_server_binaries.sh): download and verify the published x86-64 ELF payloads.
- [Dockerfile](Dockerfile): OCI images built from the fetched binaries.
- [nginx.conf](nginx.conf), [haproxy.cfg](haproxy.cfg), [lock_contention.sql](lock_contention.sql): guest configs/scripts embedded byte-for-byte into the EFI image.
- [make_tls_fixture.sh](make_tls_fixture.sh): create a short-lived CA and server identity.
- [check_server.py](check_server.py): probe the precompiled service on a booted guest.
- [check_transfer.py](check_transfer.py): fetch the nginx fixture with a small receive window and a pause.
- [check_memcached.py](check_memcached.py): two memcached clients while one receive window is full.
- [check_tls.py](check_tls.py): check the completed `s_client` process on a diagnostic image.
