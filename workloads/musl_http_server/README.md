# musl HTTP server

A small `no_std` Rust HTTP server linked statically against musl libc, used to
exercise the Linux socket and I/O ABI with a minimal static ELF.

## Files

- [build_musl_http_server.sh](build_musl_http_server.sh): build `httpd` with rustc and rust-lld into the given directory.
- [http_server.rs](http_server.rs): the server program.
- [socket.rs](socket.rs): Linux x86-64 musl socket bindings; the only owner of raw descriptors.
