# R640 toy OS

A diskless Dell PowerEdge R640 boots this Rust microhypervisor over UEFI PXE. One EFI image contains the monitor, guest services, and a workload. Programs that run on hardware include CPython, Node.js, SQLite, and Dropbear.

The [resource manager](guests/resource_manager.rs) assigns resources. The [monitor](monitor/) checks those grants, schedules vCPUs, isolates guest memory with EPT, and confines Intel I350 DMA with VT-d. The [NIC driver](guests/i350_driver.rs) and [network and file service](guests/kernel_service.rs) run in sibling VMs and communicate through [shared mailboxes](ipc/mailboxes.rs).

Applications run at guest ring 3. The [Linux compatibility shim](linux_compat/shim_entry.S) runs at guest ring 0 during startup and selected syscalls. Both compile the same [dispatch table](linux_compat/syscall_table.rs). [LSTAR entry](diagnostics/syscall_exits.md#local-entry) requires SMEP and SMAP. The shim handles local calls directly and forwards the rest to the monitor. The shim trusts monitor-installed page tables and per-thread stacks. EPT still limits each container’s memory. The monitor currently owns process page tables and traps CR3 changes. [The migration plan](diagnostics/syscall_exits.md#process-boundary) moves both into the container shim. Each ordinary fork still uses a separate worker VM with its own EPT. Programs see one identity. File modes and umask preserve metadata for tools such as shells, while VM grants and mount boundaries control access.

Use [Linux/amd64 OCI images](workloads/container_images/oci.md) for new containers and application VMs. The build packages their files and launch settings into the EFI. The default demo is a [static HTTP server](workloads/musl_http_server/) on port 8080.

## Design goal — independent forward progress

A slow or stalled peer should block only the work that depends on it. If one client stops reading, the service should still answer other clients, accept incoming data, and release resources.

Give each resource one owner and each runnable endpoint a fair turn. Reserve reply space before accepting work. Never wait for a peer while holding a lock or the only thread that can unblock it. Treat wakeups as hints and use [published queue state](ipc/README.md#progress-under-backpressure) to decide when work can resume.

## Build and boot

Choose an unused LAN address and pass it as hexadecimal IPv4 (example: `192.0.2.10` → `0xc000020a`).

```sh
docker buildx build --build-arg TOY_IPV4=0xc000020a --output type=local,dest=out .
```

The build runs the host tests and exports `out/toy.efi`. Serve it over PXE to the test server’s MAC address only, then restore the normal boot selection. From another machine on the LAN, run:

```sh
python3 diagnostics/network_smoke.py SERVER_IP
```

The firmware, PXE path, monitor, resource manager, and shared kernel service are trusted. Shared-cache and timing side channels remain. [GPL-2.0-only](LICENSE)
