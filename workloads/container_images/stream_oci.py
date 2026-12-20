#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Stream a digest-selected OCI manifest, config and original layers."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys


@contextmanager
def blob(directory, digest):
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        raise ValueError("expected a canonical SHA-256 digest")
    fd = os.open(digest[7:], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("expected a regular OCI blob")
        yield source


def send_image(layout, digest, output):
    for part in image_chunks(layout, digest):
        output.write(part)


def image_chunks(layout, digest):
    directory = os.open(Path(layout) / "blobs/sha256", os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        with blob(directory, digest) as source:
            manifest = source.read()
        if "sha256:" + hashlib.sha256(manifest).hexdigest() != digest:
            raise ValueError("wrong manifest digest")
        document = json.loads(manifest)
        descriptors = [document["config"], *document["layers"]]
        sizes = [entry["size"] for entry in descriptors]
        if any(type(size) is not int or size < 0 for size in sizes):
            raise ValueError("invalid blob size")
        length = 8 + len(manifest) + sum(8 + n for n in sizes)
        yield struct.pack("<QQ", length, len(manifest))
        yield manifest
        for entry in descriptors:
            with blob(directory, entry["digest"]) as source:
                remaining = entry["size"]
                if os.fstat(source.fileno()).st_size != remaining:
                    raise ValueError("blob size mismatch")
                yield struct.pack("<Q", remaining)
                while remaining:
                    block = source.read(min(remaining, 1024 * 1024))
                    if not block:
                        raise ValueError("truncated OCI blob")
                    yield block
                    remaining -= len(block)
    finally:
        os.close(directory)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("layout", type=Path)
    parser.add_argument("digest")
    args = parser.parse_args()
    if sys.stdout.isatty():
        parser.error("redirect binary output to the import receiver")
    send_image(args.layout, args.digest, sys.stdout.buffer)
