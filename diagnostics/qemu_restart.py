#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise resource reuse and stale-token rejection on a fresh private QEMU boot."""
import argparse
import ipaddress
import mmap
from pathlib import Path
import re
import fcntl

from qemu_control import control_ring, packet, stop_packet, submit
from qemu_http import EthernetPeer, request


def check_http(args, expected):
    with args.ram.open("r+b") as file:
        fcntl.flock(file, fcntl.LOCK_EX)
        with mmap.mmap(file.fileno(), 0) as memory:
            peer = EthernetPeer(memory, args.serial.read_bytes())
            response = request(peer, args.address.packed, args.port)
    header, _, body = response.partition(b"\r\n\r\n")
    if not header.startswith(b"HTTP/1.1 200 OK\r\n") or body != expected:
        raise RuntimeError("unexpected HTTP response")


def restart(args):
    log = args.serial.read_bytes()
    if b"toy created " in log:
        raise RuntimeError("start with a fresh boot")
    address, capacity = control_ring(log)
    sources = [(args.request, args.layout, args.body), *args.also]
    images = [(Path(request_path), Path(layout), body.encode())
              for request_path, layout, body in sources]

    def expect(frame, status):
        result, token = submit(args.ram, address, capacity, frame)
        if result != status or bool(token) != (status == 5):
            raise RuntimeError(f"expected result {status}, got {result} with token {token}")
        return token

    previous = None
    seen = set()
    for attempt in range(args.count):
        request_path, layout, expected = images[attempt % len(images)]
        token = expect(packet(request_path, layout), 5)
        if token in seen:
            raise RuntimeError("container token was reused")
        seen.add(token)
        if previous is not None:
            expect(stop_packet(previous), 7)
        check_http(args, expected)
        expect(stop_packet(token), 6)
        expect(stop_packet(token), 7)
        previous = token
    reclaimed = re.findall(rb"^toy reclaimed [0-9a-f]+ ([0-9a-f]+)\r?$", args.serial.read_bytes(), re.M)
    if len(reclaimed) != len(seen) or {int(word, 16) for word in reclaimed} != seen:
        raise RuntimeError("reclaimed tokens differ from launches")
    print(f"{len(seen)} launches, HTTP responses and stops on one boot")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("ram", "serial", "request", "layout"):
        parser.add_argument(name, type=Path)
    parser.add_argument("address", type=ipaddress.IPv4Address)
    parser.add_argument("port", type=int)
    parser.add_argument("body")
    parser.add_argument("--count", type=int, default=8)
    parser.add_argument("--also", nargs=3, action="append", default=[],
                        metavar=("REQUEST", "LAYOUT", "BODY"),
                        help="cycle through additional deployments on the same boot")
    options = parser.parse_args()
    if options.count < max(2, len(options.also) + 1):
        parser.error("at least two launches and one per image required")
    restart(options)
