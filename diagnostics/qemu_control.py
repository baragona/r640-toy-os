#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Submit a deployment to the resource manager on a private x86 QEMU host."""
import argparse
import fcntl
from itertools import chain
import json
import mmap
from pathlib import Path
import platform
import re
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "workloads/container_images"))
from stream_oci import image_chunks


HEADER_BYTES = 20


def stop_packet(token):
    raw = json.dumps({"stop": token}).encode()
    body = struct.pack("<Q", len(raw)) + raw
    return len(body), (body,)


def control_ring(log):
    records = re.findall(rb"^toy control-v3 ([0-9a-f]+) ([0-9a-f]+)\r?$", log, re.M)
    if len(records) != 1:
        raise ValueError("expected one v3 control announcement from this boot")
    return tuple(int(word, 16) for word in records[0])


def packet(request, layout):
    raw = request.read_bytes()
    prefix = struct.pack("<Q", len(raw)) + raw
    source = json.loads(raw)["source"]
    if "clone" in source:
        return len(prefix), (prefix,)
    digest = source.get("run", source.get("freeze_when_ready"))
    image = image_chunks(layout, digest)
    header = next(image)
    total = len(prefix) + 8 + struct.unpack_from("<Q", header)[0]
    return total, chain((prefix, header), image)


def fragments(message, capacity):
    total, parts = message
    limit = capacity - 16
    if total <= 0 or limit <= 0:
        raise ValueError("invalid control message size")
    offset = 0
    data = bytearray()
    for part in parts:
        view = memoryview(part)
        while view:
            n = min(limit - len(data), len(view))
            data.extend(view[:n])
            view = view[n:]
            if offset + len(data) > total:
                raise ValueError("image exceeds declared length")
            if len(data) == limit and offset + limit < total:
                yield struct.pack("<QQ", offset, total) + data, False
                offset += limit
                data.clear()
    if offset + len(data) != total:
        raise ValueError("truncated control message")
    yield struct.pack("<QQ", offset, total) + data, True


def submit(ram, address, capacity, message, timeout=10):
    # Only for single-region x86 QEMU RAM below the PCI hole. Aligned
    # publication and a final byte store order the frame on this host.
    if platform.machine() != "x86_64" or capacity <= 16:
        raise ValueError("unsupported host or invalid frame size")
    with ram.open("r+b") as backing:
        fcntl.flock(backing, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with mmap.mmap(backing.fileno(), 0) as memory:
            if len(memory) > 2 << 30 or address % 4 or address < 0 or address + HEADER_BYTES + capacity > len(memory):
                raise ValueError("control ring outside low memory")
            for frame, final in fragments(message, capacity):
                wake, done, _, published, ack, _ = struct.unpack_from("<BBBxIII", memory, address)
                if wake != done or published != ack:
                    raise RuntimeError("previous request still in flight")
                memory[address + HEADER_BYTES:address + HEADER_BYTES + len(frame)] = frame
                struct.pack_into("<I", memory, address + 12, len(frame))
                struct.pack_into("<I", memory, address + 4, (published + 1) & 0xffffffff)
                seq = (wake + 1) & 255
                memory[address] = seq
                deadline = time.monotonic() + timeout
                while memory[address + 1] != seq:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("no manager reply")
                    time.sleep(0.01)
                result = memory[address + 2], struct.unpack_from("<I", memory, address + 16)[0]
                if result != (8, 0):
                    if not final and result[0] not in (1, 2, 4):
                        raise RuntimeError("manager dispatched incomplete request")
                    return result
                if final:
                    raise RuntimeError("manager expects more bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ram", type=Path)
    parser.add_argument("serial", type=Path)
    parser.add_argument("request", type=Path, nargs="?")
    parser.add_argument("layout", type=Path, nargs="?")
    parser.add_argument("--stop", type=int, metavar="TOKEN")
    args = parser.parse_args()
    address, capacity = control_ring(args.serial.read_bytes())
    if args.stop is None:
        if not args.request or not args.layout:
            parser.error("provide a request and an OCI layout")
        frame = packet(args.request, args.layout)
    else:
        if args.request or args.layout or not 0 < args.stop <= 0xffffff:
            parser.error("stop takes only a nonzero 24-bit container token")
        frame = stop_packet(args.stop)
    result, token = submit(args.ram, address, capacity, frame)
    status = {1: "invalid request", 2: "invalid image", 3: "verified", 4: "unsupported",
              5: "started", 6: "stopped", 7: "unknown container"}.get(result, "unknown reply")
    print(f"{status} {token}" if token else status)
    sys.exit(0 if result in (3, 5, 6) else 1)
