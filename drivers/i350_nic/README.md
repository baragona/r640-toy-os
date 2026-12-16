# Intel I350 NIC driver

This guest drives the R640's Intel I350 Ethernet controller. It fills the RX and TX descriptor rings, polls for completed frames and relays them to and from the [network and file service](../../services/network_and_file_service/) over an IPC link. Device start and queue-tail writes go through monitor calls, and VT-d limits the NIC's DMA to the driver's rings and buffers.

Current limitations: the driver uses one RX and one TX queue on function zero, polls instead of using interrupts, and must run on the boot core. It handles single-descriptor frames only.

- [main.rs](main.rs) — NIC driver entry point.
- [driver.rs](driver.rs) — Driver main loop: ring setup, frame receive and transmit.
- [dma_descriptors.rs](dma_descriptors.rs) — DMA descriptor rings and packet buffers shared with the NIC.
