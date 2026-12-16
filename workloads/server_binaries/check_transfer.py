# SPDX-License-Identifier: GPL-2.0-only
"""Fetch the nginx fixture with a small receive window and a pause halfway through."""
import argparse
import hashlib
import http.client
import socket
import struct
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("host")
parser.add_argument("--port", type=int, default=8080)
args = parser.parse_args()

size = 128 * 1024
expected = hashlib.sha256(b"".join(
    struct.pack("<I", index * 0x9e3779b1 & 0xffffffff) for index in range(size // 4)
)).digest()

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    sock.settimeout(30)
    sock.connect((args.host, args.port))
    sock.sendall(b"GET /transfer.bin HTTP/1.1\r\nHost: upstream\r\nConnection: close\r\n\r\n")
    with http.client.HTTPResponse(sock) as reply:
        reply.begin()
        if reply.status != 200 or reply.length != size:
            raise RuntimeError(f"unexpected HTTP response: {reply.status}, length {reply.length}")
        first = reply.read(size // 2)
        if len(first) != size // 2:
            raise RuntimeError("short response before pause")
        time.sleep(2)
        body = first + reply.read()
        digest = hashlib.sha256(body)
        if len(body) != size or digest.digest() != expected:
            raise RuntimeError(f"corrupt transfer: {len(body)} bytes, SHA-256 {digest.hexdigest()}")
        print(f"{args.host}: paused after {len(first)} bytes; verified {size} bytes, SHA-256 {digest.hexdigest()}")
