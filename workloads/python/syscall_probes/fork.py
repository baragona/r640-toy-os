# SPDX-License-Identifier: GPL-2.0-only
"""Exercise CPython's libc fork, private memory, and waitpid on a diskless guest."""
import os

parent = os.getpid()
for attempt in range(2):
    value = bytearray(b"parent")
    child = os.fork()
    if child == 0:
        value[:] = b"worker"
        os._exit(37 if os.getpid() != parent and os.getppid() == parent else 99)
    while True:
        pid, status = os.waitpid(-1, os.WNOHANG)
        if pid:
            break
    assert pid == child and os.waitstatus_to_exitcode(status) == 37
    assert value == b"parent"
    print(f"reaped {child}, parent memory intact", flush=True)
