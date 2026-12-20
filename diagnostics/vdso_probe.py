# SPDX-License-Identifier: GPL-2.0-only
# Loads a built guest_kernel.bin.vdso into this process and checks its clock entry
# points against a synthetic monitor clock page.
"""Run with x86-64 glibc Python and the path to a built guest_kernel.bin.vdso."""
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


def symbol(name, *args, result=c.c_int):
    # Use glibc for version lookup. Execute the same position-independent
    # code in our copy with known timestamps on the preceding page.
    address = libc.dlvsym(c.c_void_p(library._handle), name, b"LINUX_2.6")
    assert address
    return c.CFUNCTYPE(result, *args)(base + 4096 + address % 4096)


clock = symbol(b"__vdso_clock_gettime", c.c_int, c.c_void_p)
timeofday = symbol(b"__vdso_gettimeofday", c.c_void_p, c.c_void_p)
out = (c.c_long * 2)()
for source in (1, 4, 6):
    assert clock(source, out) == 0 and list(out) == [23, 456000000]
assert clock(0, out) == 0 and list(out) == [1730000000, 123000000]
assert timeofday(out, None) == 0 and list(out) == [1730000000, 123000]
assert clock(12345, out) == -22

resolution = symbol(b"__vdso_clock_getres", c.c_int, c.c_void_p)
for source in (0, 1, 3, 4, 6):
    assert resolution(source, None) == 0
    assert resolution(source, out) == 0 and list(out) == [0, 1000000]
for source in (-1, 2, 5, 64):
    assert resolution(source, out) == -22
now = symbol(b"__vdso_time", c.c_void_p, result=c.c_long)
assert now(None) == 1730000000
assert now(out) == out[0] == 1730000000
# Check time_t is not truncated to the 32-bit return type of clock_gettime.
assert libc.mprotect(c.c_void_p(base), 4096, mmap.PROT_READ | mmap.PROT_WRITE) == 0
pages[8:16] = struct.pack("Q", 5000000000999)
assert libc.mprotect(c.c_void_p(base), 4096, mmap.PROT_READ) == 0
assert now(out) == out[0] == 5000000000

# Linux accepts unaligned output buffers on x86-64. Preserve adjacent bytes.
raw = (c.c_ubyte * 18)(*([0xa5] * 18))
assert clock(0, c.byref(raw, 1)) == 0
assert bytes(raw) == b"\xa5" + struct.pack("QQ", 5000000000, 999000000) + b"\xa5"
assert resolution(32, out) == -22
# Without a wall-clock sample, use the host syscall instead of reporting zero.
assert libc.mprotect(c.c_void_p(base), 4096, mmap.PROT_READ | mmap.PROT_WRITE) == 0
pages[8:16] = bytes(8)
assert libc.mprotect(c.c_void_p(base), 4096, mmap.PROT_READ) == 0
assert clock(0, out) == 0 and out[0] > 0
assert timeofday(out, None) == 0 and out[0] > 0
assert now(out) == out[0] > 0
assert clock(1, out) == 0 and list(out) == [23, 456000000]
