# SPDX-License-Identifier: GPL-2.0-only
"""Measure diagnostic jit-bench HTTP requests and their hardware counter deltas."""
import argparse
import http.client
import socket
import struct
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("address")
args = parser.parse_args()


def counters():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        sock.connect((args.address, 6400))

        def query(name):
            sock.send(name.ljust(32, b"\0"))
            return struct.unpack("<4Q", sock.recv(33))

        publish, reopen, walks, _ = query(b"jit-counts-v1")
        *_, invalidations = query(b"scheduler-v1")
        return publish, reopen, walks, invalidations


for run in range(1, 4):
    before = counters()
    conn = http.client.HTTPConnection(args.address, 8080, timeout=90)
    try:
        start = time.monotonic()
        conn.request("GET", "/bench")
        response = conn.getresponse()
        assert (response.status, response.read()) == (200, b"512 optimized calls, checksum 131840\n")
        seconds = time.monotonic() - start
    finally:
        conn.close()
    # The boot core publishes the counters on its next millisecond tick.
    time.sleep(0.02)
    publish, reopen, walks, invalidations = (b - a for a, b in zip(before, counters()))
    print(f"run {run}: {seconds:.3f} s, {publish} RW->RX, {reopen} RX->RW, "
          f"{(publish + reopen) / seconds:.1f} flips/s, {invalidations} INVEPT, {walks} checks", flush=True)
