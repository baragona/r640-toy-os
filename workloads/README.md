# Workloads

Guest programs, container image recipes and host-side checks that the toy OS
runs or packages. Some files here are embedded into the EFI image with
`include_bytes!`/`include_str!` or served to guests, so their exact bytes matter.

## Files

- [embed_workload_files.py](embed_workload_files.py): embeds read-only workload files listed as guest-path / payload-filename.
- [test_embed_workload_files.py](test_embed_workload_files.py): tests the packager with an initial command and environment.
- [container_images/](container_images/README.md): OCI packaging tools and the Redis image.
- [musl_http_server/](musl_http_server/README.md): `no_std` Rust HTTP server linked against static musl.
- [node/](node/README.md): precompiled static Node.js HTTP server.
- [python/](python/README.md): static CPython builds, HTTP demos and syscall probes.
- [server_binaries/](server_binaries/README.md): published static server binaries (nginx, HAProxy, Redis, SQLite, ...).
- [ubuntu_binaries/](ubuntu_binaries/README.md): dynamically linked Ubuntu grep/sed/mawk.

### Launch recipes

`launch_profile.sh` translates image settings into fork, exec and file recovery
requirements before the guest build. `launch_programs.py` supplies executable
tags and per-process command lines to `embed_workload_files.py`.
`test_launch_programs.py` checks these defaults and explicit argument overrides.

[stream_grants.sh](stream_grants.sh) assigns connect and listen rights to private stream endpoints.
