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
- [scheduling_policy.rs](resource_manager/scheduling_policy.rs) — Build-time CPU masks, vCPU counts and quanta per VM ID.
- [oci_import.rs](oci_import.rs) verifies borrowed manifest, configuration and layer bytes against a requested OCI digest. The runtime transport and filesystem index are still pending.
- [oci_import_tests.rs](oci_import_tests.rs) exercises the verifier with complete and corrupt image inputs.
