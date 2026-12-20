# Keeping live migration possible

Live migration is a design goal. There is no checkpoint or restore operation today.
A useful first test would restore a stopped container on a host with different
CPU numbers, physical memory, NIC queues and clock origin.

## What moves

- Carry domain-relative process, thread and vCPU identities. Rebuild host CPU
  assignments and host frame mappings in the destination monitor. Shared layouts
  use checked offsets from region bases. Guest virtual pointers in ordinary
  application memory remain valid when the guest address space is restored.
- Preserve IP and MAC as a network grant owned by the container. The destination
  must be able to route that identity before it can accept a migration.
- Keep private state with the container. While a service owns sockets, its
  checkpoint unit must include open descriptions, duplicated references, TCP
  state, pending requests and timers for that container. Rebuild indexes from
  stable IDs. Copying just the application VM would lose connections.
- Preserve monotonic time, the last virtual TSC sample and outstanding deadlines.
  Rebase both the vDSO and emulated counter on the destination clock. Define
  whether downtime counts toward timeouts and apply that choice once. Realtime
  remains a separate wall clock.
- Identify a stream independently of its transport. At cutover, preserve unread
  bytes in both directions, published and acknowledged positions, and half-close
  state. A peer staying behind needs a replacement transport that resumes at
  those positions. Until one exists, migrate connected peers together or reject
  the move before stopping them.

## What stays behind

Quiesce writers and drain or cancel device requests. Fence the old CPU and DMA
mappings, wait for invalidation acknowledgements, then recycle pages. A generation
detects stale handles but cannot stop an outstanding DMA write. Recreate queues
and issue fresh grants on the destination. Only one host may transmit with the
container's identity. If ownership is uncertain, leave the destination paused.

## Current constraints

- [IPv4](../services/network_and_file_service/ethernet_ipv4_udp.rs) uses a
  build-time address per service build. [Private Ethernet](../services/network_and_file_service/network_and_file_service.rs)
  derives a local MAC from that IP. The external path receives the physical MAC
  from the [driver](../drivers/i350_nic/driver.rs). Neither path restores a
  runtime network grant.
- [Socket state](../services/network_and_file_service/sockets.rs) lives in the
  service VM, including when a container has its own service instance.
- [Virtual TSC](../monitor/virtual_tsc.rs) tracks the last sample per VM.
  The [clock page](../monitor/guest_memory.rs) uses a shared monitor clock.
  Restoring the last sample alone would leave deadlines on the old time base.
