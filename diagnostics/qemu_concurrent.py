#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check simultaneous runtime containers on separate, unpaired private Ethernet links."""
import argparse
import fcntl
import ipaddress
import json
import mmap
import time
from pathlib import Path
from tempfile import TemporaryDirectory

from qemu_control import control_ring, packet, stop_packet, submit
from qemu_http import EthernetPeer, request


def exercise(args):
    log = args.serial.read_bytes()
    if b"toy created " in log:
        raise RuntimeError("start with a fresh boot")
    address, capacity = control_ring(log)
    seen = set()

    def expect(message, status):
        result, token = submit(args.ram, address, capacity, message)
        if result != status or bool(token) != (status == 5):
            raise RuntimeError(f"expected {status}, got {result} with token {token}")
        return token

    def start(source):
        path, layout, expected = source
        network = json.loads(Path(path).read_bytes())["network"]
        ip = ipaddress.IPv4Address(network["ipv4"])
        token = expect(packet(Path(path), Path(layout)), 5)
        if token in seen:
            raise RuntimeError("reused token")
        seen.add(token)
        # Capture the grant before staging another image. Never use it after stop.
        return token, ip.packed, network.get("listen_port", args.port), expected.encode(), args.serial.read_bytes()

    def check(container):
        token, ip, port, expected, records = container
        with args.ram.open("r+b") as file:
            fcntl.flock(file, fcntl.LOCK_EX)
            with mmap.mmap(file.fileno(), 0) as memory:
                peer = EthernetPeer(memory, records)
                response = request(peer, ip, port)
        header, _, body = response.partition(b"\r\n\r\n")
        if not header.startswith(b"HTTP/1.1 200 OK\r\n") or body != expected:
            raise RuntimeError(f"unexpected HTTP response for {token}")
        return {peer.rx, peer.tx}

    # One host clock. Include upload and client polling. The manager reply
    # does not prove user entry, and TCP handshake does not prove accept.
    submitted = time.monotonic_ns()
    first = start(args.image[0])
    started = time.monotonic_ns()
    check(first)
    responded = time.monotonic_ns()
    print(json.dumps(dict(submitted_ns=submitted, started_observed_ns=started,
                          http_observed_ns=responded, token=first[0])))
    expect(packet(Path(args.image[0][0]), Path(args.image[0][1])), 4)
    survivors = [start(source) for source in args.image[1:]]
    def check_all(containers):
        pages = set()
        for container in containers:
            grant = check(container)
            if len(grant) != 2 or pages.intersection(grant):
                raise RuntimeError("independent services share an Ethernet page")
            pages.update(grant)

    check_all([first, *survivors])
    expect(stop_packet(first[0]), 6)
    replacement = start(args.image[0])
    expect(stop_packet(first[0]), 7)
    check_all([replacement, *survivors])
    expect(stop_packet(replacement[0]), 6)
    for survivor in survivors:
        check(survivor)
        expect(stop_packet(survivor[0]), 6)
    # Reuse the same services without network grants. All may coexist
    # without reserving addresses or publishing host-visible Ethernet pages.
    before = args.serial.stat().st_size
    with TemporaryDirectory() as root:
        tokens = []
        for path, layout, _ in args.image:
            config = json.loads(Path(path).read_bytes())
            del config["network"]
            offline = Path(root) / "request.json"
            offline.write_text(json.dumps(config))
            tokens.append(expect(packet(offline, Path(layout)), 5))
        if len(set(tokens)) != len(tokens) or seen.intersection(tokens):
            raise RuntimeError("offline launch reused a token")
        # Exhaust the same pool with one immutable image. Each packet has a
        # streaming body, so construct it again on every submission.
        while True:
            status, token = submit(args.ram, address, capacity, packet(offline, Path(layout)))
            if (status, token) == (4, 0):
                break
            if status != 5 or not token or token in seen or token in tokens:
                raise RuntimeError(f"invalid capacity response {status}, token {token}")
            tokens.append(token)
        print(f"Simultaneous offline containers: {len(tokens)}")
        retired = tokens.pop()
        expect(stop_packet(retired), 6)
        replacement = expect(packet(offline, Path(layout)), 5)
        if replacement == retired or replacement in tokens or replacement in seen:
            raise RuntimeError("capacity recovery reused a token")
        tokens.append(replacement)
        expect(stop_packet(retired), 7)
        expect(packet(offline, Path(layout)), 4)
        for token in reversed(tokens):
            expect(stop_packet(token), 6)
    if b"toy ethernet-" in args.serial.read_bytes()[before:]:
        raise RuntimeError("unrequested Ethernet grant")
    print("Concurrent HTTP, duplicate address rejection, replacement, survivor and offline checks passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ram", type=Path)
    parser.add_argument("serial", type=Path)
    parser.add_argument("port", type=int)
    parser.add_argument("--image", nargs=3, action="append", required=True,
                        metavar=("REQUEST", "LAYOUT", "BODY"))
    options = parser.parse_args()
    if len(options.image) < 2:
        parser.error("supply at least two --image groups with different IPv4 addresses")
    exercise(options)
