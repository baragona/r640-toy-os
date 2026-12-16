# Services

Services are guest VMs that implement operating-system functionality for containers, such as networking and files. Each runs in its own VM and talks to drivers and workloads through IPC links rather than sharing memory with the monitor.

The [resource manager](../resource_manager/resource_manager.rs) grants replies to the service VM for each private process bank. The primary and peer can run separate instances of the same network and file service. Processes within each bank share that instance and trust it for file and network semantics.

- [network_and_file_service/](network_and_file_service/) — Linux socket and file calls, TCP/IP, tmpfs and pipes for container workloads.
