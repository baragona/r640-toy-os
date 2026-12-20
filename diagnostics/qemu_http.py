#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Make one HTTP request over the unpaired Ethernet rings of a private QEMU boot."""
import argparse
import fcntl
import ipaddress
import mmap
from pathlib import Path
import platform
import re
import struct
import time


def record(log, name):
    values = re.findall(rb"^toy ethernet-" + name + rb" ([0-9a-f]+) ([0-9a-f]+)\r?$", log, re.M)
    if len(values) != 1:
        raise ValueError("need one private service from this boot")
    return tuple(int(v, 16) for v in values[0])


class EthernetPeer:
    """The service owns TX. Only this client may write RX on an unpaired link."""

    def __init__(self, memory, log):
        self.memory = memory
        # Read only the current launch. Reject missing or ambiguous page records.
        log = log.rsplit(b"toy staged ", 1)[-1]
        self.rx, owner = record(log, b"rx")
        self.tx, other = record(log, b"tx")
        self.published, self.ack = record(log, b"counters")
        self.length, self.payload = record(log, b"frame")
        if owner != other or self.rx == self.tx or any(
            p % 4096 or not 0 < p <= len(memory) - 4096 for p in (self.rx, self.tx)
        ) or not (self.published == 0 and self.ack == 4 and 8 <= self.length
                  and self.length % 4 == 0 and self.length + 4 <= self.payload <= 4096 - 2048):
            raise ValueError("invalid Ethernet layout")
        self.deadline = time.monotonic() + 10

    def read(self, address):
        return struct.unpack_from("<I", self.memory, address)[0]

    def write(self, offset, value):
        struct.pack_into("<I", self.memory, self.rx + offset, value)

    def wait(self):
        if time.monotonic() >= self.deadline:
            raise TimeoutError("Ethernet exchange timed out")
        time.sleep(0.001)

    def send(self, frame):
        if not 14 <= len(frame) <= 2048:
            raise ValueError("invalid frame size")
        position = self.read(self.rx + self.published)
        while position != self.read(self.tx + self.ack):
            self.wait()
        start = self.rx + self.payload
        self.memory[start:start + len(frame)] = frame
        self.write(self.length, len(frame))
        self.write(self.published, (position + 1) & 0xffffffff)

    def receive(self, until=None):
        cursor = self.read(self.rx + self.ack)
        while cursor == (position := self.read(self.tx + self.published)):
            if until is not None and time.monotonic() >= until:
                return None
            self.wait()
        size = self.read(self.tx + self.length)
        if not 14 <= size <= 2048 or position != (cursor + 1) & 0xffffffff:
            raise ValueError("invalid frame")
        start = self.tx + self.payload
        frame = self.memory[start:start + size]
        self.write(self.ack, position)
        return frame


def checksum(data):
    data += bytes(len(data) % 2)
    total = sum(n for n, in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def request(peer, target, port):
    client = target[:3] + bytes([16 if target[-1] != 16 else 17])
    mac = b"\x02\0" + client
    remote = b"\x02\0" + target
    seq, ack = 100, 0

    def send(flags, body=b""):
        nonlocal seq
        tcp = struct.pack("!HHIIBBHHH", 45000, port, seq, ack, 80, flags, 32768, 0, 0) + body
        pseudo = client + target + struct.pack("!HH", 6, len(tcp))
        tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
        ip = struct.pack("!BBHHHBBH", 69, 0, len(tcp) + 20, 1, 0, 64, 6, 0) + client + target
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        peer.send(remote + mac + b"\x08\0" + ip + tcp)
        seq += len(body) + bool(flags & 3)

    # VM start can precede listen(). Retransmit only the SYN, with the
    # original sequence number, within the same exchange deadline.
    initial = seq
    send(2)
    interval = 0.1
    syn_deadline = time.monotonic() + interval
    response = bytearray()
    while True:
        frame = peer.receive(syn_deadline)
        if frame is None:
            seq = initial
            send(2)
            interval *= 2
            syn_deadline = time.monotonic() + interval
            continue
        if frame[:14] != mac + remote + b"\x08\0" or frame[26:34] != target + client:
            raise ValueError("unexpected Ethernet peer")
        ip = frame[14:34]
        tcp = frame[34:14 + int.from_bytes(ip[2:4], "big")]
        if checksum(ip) or checksum(target + client + struct.pack("!HH", 6, len(tcp)) + tcp):
            raise ValueError("bad IPv4 or TCP checksum")
        src, dst, start, end, offset, flags = struct.unpack_from("!HHIIBB", tcp)
        if (src, dst) != (port, 45000) or flags & 4:
            raise ConnectionError("unexpected ports or connection reset")
        if flags & 2:
            if not flags & 16 or end != seq:
                raise ValueError("invalid SYN-ACK")
            if syn_deadline is None:
                raise ValueError("unexpected SYN after handshake")
            syn_deadline = None
            ack = (start + 1) & 0xffffffff
            send(16)
            send(24, b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            continue
        body = tcp[(offset >> 4) * 4:]
        if not body and not flags & 1:
            continue
        # A close can retransmit the final write with FIN attached before
        # the service sees our ACK. Require identical overlapping bytes.
        overlap = (ack - start) & 0xffffffff
        if overlap > len(response) or end != seq:
            raise ValueError(f"unexpected TCP sequence {start}/{ack}, ACK {end}/{seq}")
        if overlap:
            if body[:overlap] != response[-overlap:][:len(body)]:
                raise ValueError("inconsistent TCP retransmission")
            if overlap > len(body):
                send(16)
                continue
            body = body[overlap:]
        response.extend(body)
        ack = (ack + len(body) + (flags & 1)) & 0xffffffff
        send(16)
        if flags & 1:
            send(17)
            return bytes(response)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ram", type=Path)
    parser.add_argument("serial", type=Path)
    parser.add_argument("address", type=ipaddress.IPv4Address)
    parser.add_argument("port", type=int)
    args = parser.parse_args()
    if platform.machine() != "x86_64":
        parser.error("requires an x86_64 QEMU host")
    with args.ram.open("r+b") as file:
        fcntl.flock(file, fcntl.LOCK_EX)
        with mmap.mmap(file.fileno(), 0) as memory:
            peer = EthernetPeer(memory, args.serial.read_bytes())
            reply = request(peer, args.address.packed, args.port)
            print(reply.decode("ascii"))
            if not reply.startswith(b"HTTP/1.1 200 OK\r\n"):
                raise SystemExit(1)
