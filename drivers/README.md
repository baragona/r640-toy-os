# Drivers

Device drivers run as isolated guest VMs, not inside the monitor. The monitor grants each driver only its device's MMIO registers and confines the device's DMA with VT-d, so a faulty driver or device cannot reach other memory.

Only one driver exists today, for the Intel I350 NIC on the Dell R640.

- [i350_nic/](i350_nic/) — Intel I350 Ethernet driver guest.
