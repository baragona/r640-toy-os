# SPDX-License-Identifier: GPL-2.0-only
# Loads the built guest kernel on the host and calls its local syscall handler
# directly to test stack-backed copies (uname, times, sigprocmask, ...).
"""Run with x86-64 Python and the output directory of build_guest_kernel.sh."""
import ctypes as c
from pathlib import Path
import platform
import random
import struct
import sys

assert platform.machine() == "x86_64"
build = Path(sys.argv[1])
symbols = (build / "guest_kernel.map").read_text().splitlines()


def address(name):
    return int(next(line.split()[0] for line in symbols if line.split()[-1:] == [name]), 16)


libc = c.CDLL(None)
libc.mmap.restype = c.c_void_p


def reserve(base, size):
    # Private anonymous, MAP_FIXED_NOREPLACE. Never replace existing mappings.
    assert libc.mmap(base, size, 3, 0x100022, -1, 0) == base


image = (build / "guest_kernel.bin").read_bytes()
# A userspace process cannot execute STAC/CLAC. Emulate these two SMAP
# instructions as no-ops in the test copy of the code page only. The QEMU
# entry probe runs the pristine image with hardware access checks enabled.
code = image[:4096]
for instruction in (bytes.fromhex("0f 01 cb"), bytes.fromhex("0f 01 ca")):
    assert instruction in code
    code = code.replace(instruction, b"\x90" * 3)
image = code + image[4096:]
base = address("guest_kernel_start")
reserve(base, len(image) + 4096)
c.memmove(base, image, len(image))
assert libc.mprotect(base, len(image), 5) == 0
clock = base + len(image)
c.memmove(clock, struct.pack("<QQ", 8765, 1234), 16)
assert libc.mprotect(clock, 4096, 1) == 0

word = c.c_uint64
thread = (word * 4)()
dispatch = c.CFUNCTYPE(c.c_int64, *([word] * 7))(address("dispatch_guest_kernel_syscall"))
context = c.addressof(thread)
start, end = 0x1e0000, 0x1ff000
reserve(start, end - start)
# No monitor is present to satisfy CPUID copy calls.
for dst in [start, start + 4093, end - 8]:
    word.from_address(dst).value = 0xabcde
    thread[2] = 0x12345
    assert dispatch(2, dst, dst, 14, context, 8, 0) == 0
    assert thread[2] == 0xabcde and word.from_address(dst).value == 0x12345
    assert dispatch(dst, 0, 0, 201, context, 0, 0) == 1
    assert word.from_address(dst).value == 1
for dst in [start, start + 4093, end - 16]:
    assert dispatch(0, dst, 0, 228, context, 0, 0) == 0
    assert struct.unpack("<QQ", c.string_at(dst, 16)) == (1, 234000000)

# Compare real, effective and saved IDs with their scalar syscalls.
for nr, scalar in [(118, 102), (120, 104)]:
    identity = dispatch(0, 0, 0, scalar, context, 0, 0)
    assert identity == 65534
    for dst in (start, start + 4093, end - 12):
        c.memset(dst, 0xff, 12)
        assert dispatch(dst, dst + 4, dst + 8, nr, context, 0, 0) == 0
        assert c.string_at(dst, 12) == struct.pack("<III", *([identity] * 3))
    assert dispatch(start, start, start, nr, context, 0, 0) == 0
    assert c.c_uint32.from_address(start).value == identity

# uname must finish with no service or monitor, including across a page.
uts = b"".join(field.ljust(65, b"\0") for field in
               (b"Linux", b"toy", b"5.10.0", b"toy ABI", b"x86_64", b""))
for dst in (start, start + 4093, end - len(uts)):
    c.memset(dst, 0xff, len(uts))
    assert dispatch(dst, 0, 0, 63, context, 0, 0) == 0
    assert c.string_at(dst, len(uts)) == uts

# times uses the monotonic sample (8765 ms), truncated to whole 10 ms ticks.
assert dispatch(0, 0, 0, 100, context, 0, 0) == 876
for dst in (start, start + 4093, end - 32):
    c.memset(dst, 0xff, 32)
    assert dispatch(dst, 0, 0, 100, context, 0, 0) == 876
    assert c.string_at(dst, 32) == bytes(32)

# The input mask must be captured before copying out the previous mask,
# including when the two unaligned spans overlap across a page boundary.
rng = random.Random(0x51A1)
for i in range(4096):
    page = rng.randrange(start + 4096, end, 4096)
    src = page - rng.randrange(1, 9)
    dst = src + rng.randrange(-7, 8)
    before = rng.randbytes(24)
    c.memmove(src - 8, before, len(before))
    old = thread[2] = rng.getrandbits(64)
    expected = bytearray(before)
    offset = dst - src + 8
    expected[offset:offset + 8] = struct.pack("<Q", old)
    assert dispatch(2, src, dst, 14, context, 8, 0) == 0
    assert thread[2] == struct.unpack_from("<Q", before, 8)[0]
    assert c.string_at(src - 8, len(before)) == expected
