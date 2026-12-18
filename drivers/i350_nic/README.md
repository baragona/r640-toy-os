# Intel I350 NIC driver

This guest drives the R640's Intel I350 Ethernet controller. It fills the RX and TX descriptor rings, polls for completed frames and relays them to and from the [network and file service](../../services/network_and_file_service/) over an IPC link. Device start and queue-tail writes go through monitor calls, and VT-d limits the NIC's DMA to the driver's rings and buffers.

The driver uses one RX and one TX queue on function zero and handles single-descriptor frames on the boot core. After 32 empty polls it yields until the service signals queued TX at its next idle yield or the monitor ticks. Both sides recheck incoming frames after arming their wait. The first incoming packet after a quiet period can therefore wait for a tick plus scheduling time. Hardware interrupts remain masked. Returning an RX descriptor also wakes the associated service if parked.

- [main.rs](main.rs) — NIC driver entry point.
- [driver.rs](driver.rs) — Driver main loop: ring setup, frame receive and transmit.
- [dma_descriptors.rs](dma_descriptors.rs) — DMA descriptor rings and packet buffers shared with the NIC.
