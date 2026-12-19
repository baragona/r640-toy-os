#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Write the monitor's read-only file payload from an ordered package index."""
import argparse
import hashlib
from pathlib import Path
import re
import struct
import tempfile


def write_payload(rows, destination):
    # Each record is a byte offset from the start of the data and a length.
    # Names stay in the trusted package index shared with the file service.
    sources = {}
    records = bytearray()
    size = 0
    for _, source in rows:
        if source not in sources:
            length = source.stat().st_size
            sources[source] = (size, length)
            size += length
        records.extend(struct.pack("<QQ", *sources[source]))
    with tempfile.NamedTemporaryFile(dir=destination.parent) as out:
        out.write(records)
        for source, (offset, length) in sources.items():
            digest = hashlib.sha256()
            with source.open("rb") as data:
                while chunk := data.read(1024 * 1024):
                    digest.update(chunk)
                    out.write(chunk)
            if out.tell() != len(records) + offset + length:
                raise ValueError("file size changed during packing")
            if re.fullmatch("[0-9a-f]{64}", source.name) and digest.hexdigest() != source.name:
                raise ValueError("package file digest mismatch")
        out.flush()
        destination.hardlink_to(out.name)


def package_rows(root):
    rows = []
    for line in (root / "files.list").read_text().splitlines():
        name, digest = line.rsplit(" ", 1)
        if not name.startswith("/") or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError("invalid package entry")
        if rows and name <= rows[-1][0]:
            raise ValueError("expected unique sorted paths")
        rows.append((name, root / digest))
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    write_payload(package_rows(args.package), args.destination)
