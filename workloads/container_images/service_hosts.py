# SPDX-License-Identifier: GPL-2.0-only
"""Build an image-local /etc/hosts from its packaged file and deployment records."""
from ipaddress import IPv4Address
from pathlib import Path
import re

HOSTS = "/etc/hosts"
LABEL = re.compile(rb"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")


def add_service_hosts(rows, records, destination):
    if not records.is_file():
        return rows
    original = dict(rows).get(HOSTS)
    hosts = Path(original).read_bytes() if original else b"127.0.0.1 localhost\n::1 localhost\n"
    existing = set()
    for line in hosts.splitlines():
        fields = line.partition(b"#")[0].split()
        existing.update(name.lower() for name in fields[1:])
    additions = []
    for line in records.read_bytes().splitlines():
        fields = line.partition(b"#")[0].split()
        if not fields:
            continue
        if len(fields) != 2:
            raise ValueError("expected IPv4 address and service name")
        address, name = fields
        address = str(IPv4Address(address.decode("ascii"))).encode()
        if len(name) > 253 or not all(LABEL.fullmatch(label) for label in name.split(b".")):
            raise ValueError("invalid service hostname")
        if name.lower() in existing:
            raise ValueError("duplicate service hostname in deployment or packaged /etc/hosts")
        existing.add(name.lower())
        additions.append(address + b" " + name + b"\n")
    if not additions:
        return rows
    destination.write_bytes(hosts + (b"\n" if hosts and not hosts.endswith(b"\n") else b"") + b"".join(additions))
    return [(name, path) for name, path in rows if name != HOSTS] + [(HOSTS, str(destination.resolve()))]
