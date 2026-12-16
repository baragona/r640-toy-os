# SPDX-License-Identifier: GPL-2.0-only
"""Exercise two independent memcached clients while one receive window is full."""
import argparse
import array
import fcntl
import socket
import termios
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("host")
parser.add_argument("--port", type=int, default=8080)
parser.add_argument("--workers", type=int, choices=(1, 2), help="expected memcached worker count")
args = parser.parse_args()
address = (args.host, args.port)
value = bytes(range(256)) * 128
copies = 16


def expect(stream, data):
    actual = stream.read(len(data))
    if actual != data:
        raise RuntimeError(f"invalid response: expected {len(data)} bytes, got {actual[:80]!r}")


with socket.socket() as slow:
    slow.settimeout(30)
    slow.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    slow.connect(address)
    with slow.makefile("rb") as replies:
        slow.sendall(b"set large 0 0 32768\r\n" + value + b"\r\n")
        expect(replies, b"STORED\r\n")
        slow.sendall(b"get large\r\n" * copies)
        # Wait for a reply to start, leaving all its bytes in the receive queue.
        if not slow.recv(1, socket.MSG_PEEK):
            raise RuntimeError("first client closed before its response")
        # Wait for the unread receive queue to fill and settle before opening B.
        queued = array.array("i", [0])
        deadline = time.monotonic() + 5
        previous = 0
        stable_since = time.monotonic()
        while time.monotonic() < deadline:
            fcntl.ioctl(slow, termios.FIONREAD, queued, True)
            if queued[0] != previous:
                previous = queued[0]
                stable_since = time.monotonic()
            if previous >= 2048 and time.monotonic() - stable_since >= 0.5:
                break
            time.sleep(0.025)
        else:
            raise RuntimeError(f"first client's receive queue did not settle: {previous} bytes")
        with socket.create_connection(address, timeout=10) as fast, fast.makefile("rb") as other:
            fast.sendall(b"set small 0 0 3\r\nxyz\r\nget small\r\n")
            expect(other, b"STORED\r\nVALUE small 0 3\r\nxyz\r\nEND\r\n")
            fast.sendall(b"stats\r\n")
            workers = None
            for _ in range(256):
                line = other.readline(1024)
                if line == b"END\r\n":
                    break
                if not line.startswith(b"STAT ") or not line.endswith(b"\r\n"):
                    raise RuntimeError(f"invalid stats response: {line[:80]!r}")
                if line.startswith(b"STAT threads "):
                    workers = int(line.split()[2])
            else:
                raise RuntimeError("unterminated stats response")
            if workers is None or (args.workers is not None and args.workers != workers):
                raise RuntimeError(f"unexpected memcached worker count: {workers}")
        for _ in range(copies):
            expect(replies, b"VALUE large 0 32768\r\n" + value + b"\r\nEND\r\n")
print(f"{workers} workers; {previous} bytes queued on paused client; second client completed before first resumed; verified {copies * len(value)} bytes")
