# Forwarded syscall dispatch

- [service_request.rs](service_request.rs) checks arguments and encodes a request with a reply plan.
- [syscall_tests.rs](syscall_tests.rs) exercises the dispatch table, user copies and reply validation.
- [forwarded_linux_syscalls.rs](../forwarded_linux_syscalls.rs) owns pending state and applies the reply plan.
