# Services

Services are guest VMs that implement operating-system functionality for containers, such as networking and files. Each runs in its own VM and talks to drivers and workloads through IPC links rather than sharing memory with the monitor.

Today there is one service, the network and file service. It is trusted and shared by all containers. The goal is to stop trusting it and to give each container, or a small set of containers, its own instance.

- [network_and_file_service/](network_and_file_service/) — Linux socket and file calls, TCP/IP, tmpfs and pipes for container workloads.
