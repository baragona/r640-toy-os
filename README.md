# R640 toy OS

See the [project glossary](GLOSSARY.md) for terminology and naming rules.

Can a small Rust microhypervisor and isolated services replace a conventional Linux container host while running existing cloud applications unchanged? That host stack is the Linux kernel, an init system such as systemd, and a container runtime. The aim is a system small enough to understand and audit, with hardware isolation by default. Drivers and services run as sandboxed, restartable VMs, as in a microkernel. A secondary hypothesis is that direct IPC and fewer mode switches can eventually make this smaller stack faster per operation than Linux, as well as safer.

The core has no workload-specific code. A launch request states what a container needs, such as memory, CPUs, ports and mounts, and the OS grants exactly that. It never special-cases a particular application or image.

> **Where this design can excel: fast, dense container creation.** MicroVMs such as Firecracker must boot or restore a whole Linux guest, which takes about 125 ms cold and several milliseconds from a snapshot. Here a container needs no guest Linux. It is a process, a small guest kernel and a set of grants. Immutable images are shared from host memory, and the monitor knows container semantics, so it can keep VM shells ready, clone a frozen template with copy-on-write EPT and scrub pages at stop. The goal is to start a warm web server from an OCI image in under 1 ms, at least ten times faster than a snapshot restore, so that one container per request becomes practical. Protect this advantage. Keep per-container cost independent of the guest, avoid copying image bytes and rebuilding per launch, and close the syscall gap so a clone's first request is also fast.

## What works today

Diskless Dell PowerEdge R640 servers boot over UEFI PXE. The [workspace build](guest_build/README.md#workspace-layers) bundles the monitor, services and workload into one EFI image. CPython, Node.js, SQLite and Dropbear have run on real hardware. Use [Linux/amd64 OCI images](workloads/container_images/oci.md) for new workloads. The default demo is a [static HTTP server](workloads/musl_http_server/) on port 8080.

The [resource manager](resource_manager/resource_manager.rs) assigns resources. The [monitor](monitor/) enforces grants, schedules vCPUs, isolates memory with EPT and confines Intel I350 DMA with VT-d. The [NIC driver](drivers/i350_nic/driver.rs) and [network and file service](services/network_and_file_service/network_and_file_service.rs) run in sibling VMs and communicate through [RPC endpoints](ipc/guest_memory_layout/rpc_endpoint.rs).

Applications run at guest ring 3. A [ring-0 guest kernel](guest_kernel/guest_kernel_entry.S) handles selected syscalls locally and forwards others to the monitor. They share a [dispatch table](linux_abi/guest_kernel_local_syscalls/syscall_table.rs). [LSTAR entry](diagnostics/syscall_exits.md#local-entry) requires SMEP and SMAP. The monitor installs page tables and per-thread stacks, traps CR3 changes and uses a fork VM for each ordinary fork.

> **Largest performance gap.** A Linux syscall that does not block is a mode switch within the calling thread. Here the vDSO answers time calls in ring 3, and the guest kernel answers about 25 calls in ring 0, including identity, signal masks and futex calls that need no wait. The busiest calls still leave the VM: `read`, `write`, `poll`, `epoll`, `openat`, `mmap` and futex waits. Each costs a VM exit, roughly 10 to 20 times a Linux syscall, and file and socket calls also make an RPC to the service VM. Moving descriptors, pipes, polling, private futexes, tmpfs and TCP into the guest kernel closes this gap. See [syscall exits](diagnostics/syscall_exits.md).

The firmware, PXE path, monitor, resource manager and shared network and file service are trusted. Shared-cache and timing side channels remain.

## Design goals

### Threat model

- **Container workloads are hostile.** Containers may read or write only resources explicitly granted to them. Use resource budgets to bound interference between containers on shared hardware. No container may escalate to the monitor, a driver, a service or the control plane.
- **Services are untrusted and must never be shared globally.** A compromised service may affect only the containers it serves. Give each container or explicitly authorized group its own instance and validate every reply.
  - **Today**, private deployments already run separate network and file service VMs with their own RPC endpoint grants. Clients still rely on those services for correct file and network behavior.
- **Isolate the control plane.** A container must not be able to reach or influence the container management API unless it has been granted access.
- **Side channels are a lower priority.** Shared-cache and timing channels may leak data, which matters most for cryptography. They must not allow privilege escalation. Avoid relying on in-guest secrets for isolation.

### Native containers

- **Boot once.** Load, start, replace and destroy OCI workloads at runtime without rebuilding the monitor or rebooting. Each container owns its memory and CPU budget, storage and network identity. Reclaim all grants and resources on teardown.
- **Clone a warm container in under 1 ms.** Target p99 from request receipt to the first user instruction with a frozen template and clean resources ready. Track first response and copy-on-write faults separately. See the [clone acceptance test](diagnostics/container_clone.md).
- **Familiar control plane.** Manage containers through an interface compatible with most of the Docker CLI or the Docker Engine socket, whichever is simpler. Kubernetes is out of scope for now.
- **Scale with resources.** Available capacity and explicit budgets should determine how many containers, VMs, processes, threads, connections and open files can coexist. Keep image dependencies, topology, startup order and sizing in the workload. Give no special meaning to an application name or index.
- **Implement just enough Unix.** Add Linux ABI behavior when real programs need it. Present one identity and preserve mode metadata for compatibility. Enforce access through rights, mount boundaries and hardware grants. Leave out Unix account and group management.
- **Stay ready for live migration.** Keep container state free of host identity so containers can later migrate live between servers. Make network identity a revocable grant. A container can publish ports on a shared address, use its own IP, or keep its own IP and MAC when moving between servers. Containers that only use peer streams need no external network. Keep per-container state in container memory, guest time behind a monitor-controlled offset, and shared-ring streams replaceable by network transport.
- **Nest containers.** Let containers create nested containers with delegated grants and budgets. Flatten them only inside the monitor.

### Isolation and communication

- **Keep the monitor small.** Retain EPT, DMA isolation, physical grants, revocation and vCPU lifecycle. [Move process page tables, CR3 switching, fork and mmap into each container’s guest kernel](diagnostics/syscall_exits.md#process-boundary). Processes in one container share the fate of that guest kernel. Isolate containers, drivers and services from one another.
- **Run no daemons.** The OS is a library that each workload calls when it needs it, plus a monitor that multiplexes hardware. Nothing runs unless a workload request or hardware event needs it. Link per-container file and network stacks into the guest kernel. Give each container its own hardware queues rather than a broker. Deliver timers and completions as events to the owning container. Run resource management and the control plane only in response to requests. Keep shared arbiters minimal and off steady-state paths.
- **Communicate directly.** Use [byte rings](ipc/byte_ring.rs), [regions](ipc/shared_region.rs) and doorbells for pairs and groups. Share buffering and notification code across pipes, RPC, sockets and NIC queues. Local socket traffic should travel over memory streams. Use the TCP stack for external traffic.
- **Give shared state one writer.** Each producer owns its byte ring and each reader owns its cursor. Snapshot peer indices, check bounds and copy bytes before parsing. Peer data cannot confer a grant or supply a trusted pointer. Withdraw mappings before reusing pages.

### Independent forward progress

A slow or stalled peer should block only the work that depends on it. If one client stops reading, the service should still answer other clients, accept incoming data and release resources.

- Give runnable endpoints fair turns. Reserve reply space before accepting work. Never wait for a peer while holding a lock or the only thread that can unblock it.
- For independent workloads, aim for near-linear throughput scaling across CPUs and sockets until a shared resource saturates. Data paths should take no global locks. No monitor, service or scheduler structure should become something every CPU must pass through. Schedule per CPU and send wakeups between CPUs as messages.
- Waking a peer on another CPU should not require a VM exit on either side. Use polled cursors or posted interrupts.
- Keep frequent operations local to a CPU or endpoint. Shard busy services. Centralize resource allocation where useful and keep intermediaries off steady-state paths whenever peers can communicate directly.
- Treat wakeups as hints. Recheck [published queue state](ipc/README.md#progress-under-backpressure) before sleeping. Idle workloads should consume negligible CPU.
- Contain failures to the failed component and its dependents. Allow applications, containers, drivers and services to restart independently.

### Engineering

- **Prove compatibility.** Run unchanged application images and test suites, including multi-container workloads. Compare discovered test IDs, passes, failures and skips against Linux.
- **Measure the cost.** Prefer a user-space read, then a guest kernel call, then a byte ring to the responsible service. Exit to the monitor only when necessary. Set [exit budgets](diagnostics/syscall_exits.md) from steady-state measurements. Measure whether direct IPC and fewer mode switches lower the cost per operation compared with Linux on the same hardware.
- **Widen hardware support gradually.** Start with the Dell R640. Later targets are other bare-metal x86-64 servers, then cloud VMs, and possibly arm64. Keep architecture-specific and device-specific code isolated.
- **Reuse existing drivers.** We chose GPL-2.0-only for compatibility with Linux. Port drivers from Linux and the BSDs, adapting them to isolated driver VMs or rewriting them in Rust as needed. Check each file’s license for compatibility and preserve upstream attribution and required notices, including in Rust ports.
- **Work toward proofs.** Formally verify selected components once the guarantees they must provide have been defined.
- **Layer dependencies strictly.** Organize the project as a Cargo workspace of small crates with dependencies running only one way. `abi` holds shared numbers and layouts. `ipc` and `linux_abi` provide the hardened primitives. Independent leaf crates such as `monitor`, `guest_kernel`, each service, each driver and `resource_manager` depend only on lower layers and never on one another. Inside each crate, modules also form a hierarchy without cycles. The [workspace checks](guest_build/test_workspace.py) find no cycles in explicit module references, including tests.
- **Design for review.** Use safe Rust wherever possible. Keep one canonical execution model, share implementations where isolation permits and delete obsolete paths. Favor descriptive filenames, logical directories and few dependencies. Make concurrency rules simple enough to explain, then test them with Loom and fuzzing. Document current limitations alongside goals.

### Code quality principles

1. **Never name a workload in the core.** Code in `monitor`, `guest_kernel`, `abi`, the services, the drivers and `resource_manager` must not mention an application, program, script, test or demo by name, branch on what is running, or contain values tuned for one application. Workloads supply argv, environment, files, ports and sizes through their image and launch recipe. When a workload needs new behavior, add a general mechanism, configured by a right or budget, that any workload could use. If you are about to write `if executable == …`, or a comment that explains code by naming an application, the code belongs in `workloads/` or a general mechanism is missing.
2. **Keep dependencies a directed acyclic graph.** Crates and the modules inside them form a hierarchy: each depends only on things below it, and nothing depends back up. Never break a cycle with a callback, a global or a `#[path]` include. Move the shared part down into its own module instead. If two modules need each other, they are one module or are missing a lower one. The [workspace checks](guest_build/test_workspace.py) reject cycles.
3. **Let the compiler enforce rules.** Express layering, address kinds, validated peer data and error cases as types and crate boundaries, so that violations fail to compile.
4. **Do each thing one way.** Use one configuration, one path per mechanism and one place for each concept. Delete the old path once its replacement lands.
5. **Distrust at the boundary, trust inside.** Parse untrusted input once, where it enters, into checked types. Code past that point handles only valid values.
6. **Contain dangerous code.** Confine `unsafe`, hardware access and shared memory to a few small modules with thorough tests.
7. **Make feedback fast, local and automatic.** Anyone should be able to build and test with one command and no special environment. Run [./check.sh](check.sh) with Docker Buildx for source whitespace checks, lints, host tests, fuzzers, Loom models and structural checks, such as dependency layering and README file lists. Run it before every push. There is no hosted CI yet.
8. **Write code to be read.** Format consistently, keep files short, choose names that explain themselves and keep documentation checkable against the code.
9. **Keep units small, with explicit state.** A function should do one thing and fit on a screen. A module should have one responsibility and a narrow interface. Pass state explicitly or give it a single owner, rather than spreading it across global flags. Model lifecycles as enums of states, not combinations of booleans. Branch on rights, not on who the caller is. When a fix would lengthen a large function or add another special case, refactor first.
10. **Handle each call in the lowest layer that owns its state.** The layers, cheapest first, are ring 3 (vDSO and mapped pages), the container's guest kernel, a peer ring, the monitor and a service. Time and read-only identity belong in ring 3. State private to one container belongs in its guest kernel: descriptors, pipes, poll and epoll, futexes, signals, memory mappings, tmpfs and its TCP stack. Traffic between granted peers belongs on rings they share directly. The monitor creates, maps and revokes grants and handles faults. A service holds only state that mutually distrusting containers share. Code that handles a call above its layer must say why. Still open: futexes in regions shared across containers, and the first mapping of a shared file.
11. **Name things for what they are.** A name says what a thing is or what it has authority over, never how it is built, when it launched or what it resembles. Use standard terms such as page, ring, doorbell, vCPU and process with their usual meanings, and invent a word only when none exists. Give each concept one noun and each noun one concept. Put the owner first, then the thing, then any qualifier. Give each identity and address space its own type, and put units last. The [glossary](GLOSSARY.md) lists the terms, their planned renames and the retired words that the workspace checks reject.

### Not yet goals

- **Persistent storage.** Consider this once the rest of the system is robust. Today storage is diskless tmpfs.
- **Full observability tooling.** Keep basic diagnostics for development. Expand logging, metrics and debugging tools only when real workloads need them.
- **Kubernetes integration and Unix account management.**

## Build and boot

PXE is convenient for the current diskless hardware. Choose an unused LAN address and pass it as hexadecimal IPv4 (`192.0.2.10` → `0xc000020a`).

```sh
docker buildx build --build-arg TOY_IPV4=0xc000020a --output type=local,dest=out .
```

The build runs the host tests and exports `out/toy.efi`. Serve it over PXE to the test server’s MAC address only, then restore the normal boot selection. From another machine on the LAN, run:

```sh
python3 diagnostics/network_smoke_test.py SERVER_IP
```

[GPL-2.0-only](LICENSE)
