# Resource manager

The resource manager is a guest VM that decides how resources are assigned at boot. Through monitor calls it sets each VM's CPU affinity, vCPU count and scheduling quantum, and installs signal and control grants between VMs. The monitor enforces those grants; the manager only chooses them. It is part of the trusted base.

Current limitations: the policy is fixed at build time from environment variables and five fixed VM slots, and the manager acts mainly at boot rather than managing containers at runtime.

- [main.rs](main.rs) — Resource manager entry point.
- [resource_manager.rs](resource_manager.rs) — Boot-time grant and scheduling setup for each VM.
- [scheduling_policy.rs](scheduling_policy.rs) — Build-time CPU masks, vCPU counts and quanta per VM slot.
