#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Submit a deployment to the resource manager on a private x86 QEMU host."""
import argparse
import fcntl
import io
import json
import mmap
from pathlib import Path
import platform
import re
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "workloads/container_images"))
from stream_oci import send_image


def packet(request, layout, capacity):
    class BoundedFrame(io.BytesIO):
        def write(self, data):
            if len(data) > capacity - self.tell():
                raise ValueError("request exceeds the manager's receive buffer")
            return super().write(data)

    with request.open("rb") as source_file:
        raw = source_file.read(capacity + 1)
    frame = BoundedFrame()
    frame.write(struct.pack("<Q", len(raw)))
    frame.write(raw)
    source = json.loads(raw)["source"]
    if "clone" not in source:
        digest = source.get("run", source.get("freeze_when_ready"))
        send_image(layout, digest, frame)
    return frame.getvalue()


def submit(ram, address, capacity, frame, timeout=10):
    # Only for single-region x86 QEMU RAM below the PCI hole. Aligned
    # publication and a final byte store order the frame on this host.
    if platform.machine() != "x86_64" or not 0 < len(frame) <= capacity:
        raise ValueError("unsupported host or invalid frame size")
    with ram.open("r+b") as backing:
        fcntl.flock(backing, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with mmap.mmap(backing.fileno(), 0) as memory:
            if len(memory) > 2 << 30 or address % 4 or address < 0 or address + 16 + capacity > len(memory):
                raise ValueError("control ring outside low memory")
            wake, done, _, published, ack, _ = struct.unpack_from("<BBBxIII", memory, address)
            if wake != done or published != ack:
                raise RuntimeError("previous request still in flight")
            memory[address + 16:address + 16 + len(frame)] = frame
            struct.pack_into("<I", memory, address + 12, len(frame))
            struct.pack_into("<I", memory, address + 4, (published + 1) & 0xffffffff)
            seq = (wake + 1) & 255
            memory[address] = seq
            deadline = time.monotonic() + timeout
            while memory[address + 1] != seq:
                if time.monotonic() >= deadline:
                    raise TimeoutError("no manager reply")
                time.sleep(0.01)
            return memory[address + 2]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("ram", "serial", "request", "layout"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    records = re.findall(rb"^toy control ([0-9a-f]+) ([0-9a-f]+)\r?$", args.serial.read_bytes(), re.M)
    if len(records) != 1:
        parser.error("expected one control announcement from this boot")
    address, capacity = (int(word, 16) for word in records[0])
    result = submit(args.ram, address, capacity, packet(args.request, args.layout, capacity))
    print({1: "invalid request", 2: "invalid image", 3: "verified", 4: "unsupported", 5: "started"}.get(result, "unknown reply"))
    sys.exit(0 if result in (3, 5) else 1)
