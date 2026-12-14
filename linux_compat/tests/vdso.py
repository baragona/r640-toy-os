# SPDX-License-Identifier: GPL-2.0-only
"""Run with x86-64 glibc Python and the path to a built shim.bin.vdso."""
import ctypes as c
import mmap
from pathlib import Path
import platform
import struct
import sys

assert platform.machine() == "x86_64"
image = Path(sys.argv[1]).resolve()
libc = c.CDLL(None)
library = c.CDLL(str(image))
libc.dlvsym.restype = c.c_void_p
pages = mmap.mmap(-1, 8192, prot=mmap.PROT_READ | mmap.PROT_WRITE)
base = c.addressof(c.c_char.from_buffer(pages))
pages[4096:] = image.read_bytes()
pages[:16] = struct.pack("QQ", 23456, 1730000000123)
assert libc.mprotect(c.c_void_p(base), 4096, mmap.PROT_READ) == 0
assert libc.mprotect(c.c_void_p(base + 4096), 4096, mmap.PROT_READ | mmap.PROT_EXEC) == 0


def symbol(name, *args):
    # Use glibc for version lookup. Execute the same position-independent
    # code in our copy with known timestamps on the preceding page.
    address = libc.dlvsym(c.c_void_p(library._handle), name, b"LINUX_2.6")
    assert address
    return c.CFUNCTYPE(c.c_int, *args)(base + 4096 + address % 4096)


clock = symbol(b"__vdso_clock_gettime", c.c_int, c.c_void_p)
timeofday = symbol(b"__vdso_gettimeofday", c.c_void_p, c.c_void_p)
out = (c.c_long * 2)()
for source in (1, 4, 6):
    assert clock(source, out) == 0 and list(out) == [23, 456000000]
assert clock(0, out) == 0 and list(out) == [1730000000, 123000000]
assert timeofday(out, None) == 0 and list(out) == [1730000000, 123000]
assert clock(12345, out) == -22
