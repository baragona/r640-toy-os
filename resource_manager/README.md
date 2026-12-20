# Resource manager

The resource manager is a guest VM that decides how resources are assigned at boot. Through monitor calls it sets each VM's CPU affinity, vCPU count and scheduling quantum, and installs signal and control grants between VMs. The monitor enforces those grants; the manager only chooses them. It is part of the trusted base.

`ResourceManager::launch` establishes grants before resuming the corresponding
vCPUs. The manager then parks in `WAIT`. Each wake calls `handle_notification`
once to check health commands, stop finished containers, resume dependent
processes and redistribute CPU time. Multiple completions can share a wake,
so handlers read current state and leave unfinished work for the next call.

The manager still occupies a VM and its policy is fixed at build time. Moving
the two entry points behind a control-plane API will require a caller with the
manager's rights and an owner for its state across requests.

- [main.rs](main.rs) — Resource manager entry point.
- [resource_manager.rs](resource_manager.rs) — Launch and lifecycle notification handlers.
- [placement.rs](placement.rs) — Lease an independent process and service pair with an optional IPv4 address until retirement completes.
- [scheduling_policy.rs](resource_manager/scheduling_policy.rs) — Build-time CPU masks, vCPU counts and quanta per VM ID.
- [oci_import.rs](oci_import.rs) verifies borrowed manifest, configuration and layer bytes against a requested OCI digest.
- [oci_import_tests.rs](oci_import_tests.rs) exercises the verifier with complete and corrupt image inputs.

The import client takes a layout directory and a canonical manifest digest.
The request supplies the expected digest independently. The transport sends
one length-prefixed frame containing the manifest, config and each layer in
manifest order. Every length is a little-endian u64 counting payload bytes
only. The receiver must bound the frame by the import budget before buffering
it and keep the verified bytes immutable. The decoder borrows the original
bytes. The QEMU control ring exercises this interface after boot.
- [layer_decoder.rs](layer_decoder.rs) expands tar or gzip layers under a shared byte budget and checks their uncompressed digests before publication.
- [tar_entries.rs](tar_entries.rs) reads original OCI tar records incrementally, preserving links, whiteouts, device metadata and extended headers.
- [image_index.rs](image_index.rs) merges layers and indexes immutable file contents by their offsets in staged storage.
- [launch_request.rs](launch_request.rs) decodes run and freeze requests by immutable manifest digest and clone requests by template ID and generation. All three require a fresh budget. The private base starts a static executable for run requests. Freeze and clone return unsupported.
- [control_port.rs](control_port.rs) receives a launch request followed by an OCI import frame on the manager's private control ring. The monitor acknowledges a checked private snapshot before the manager reports verification.
- [image_command.rs](image_command.rs) converts image process defaults to a checked exec packet and working directory.
- [prepared_image.rs](prepared_image.rs) stages a checked image directory, payload and command and resolves the executable inside the image.
