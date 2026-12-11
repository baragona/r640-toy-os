#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Package selected image files for the toy OS's existing files.list loader."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tarfile
import tempfile

from image_files import ImageFiles


def package(bundle, destination, paths):
    if destination.exists():
        raise FileExistsError(destination)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp, tarfile.open(bundle / "rootfs.tar") as tar:
        fs = ImageFiles(tar)
        out = Path(tmp) / "payload"
        out.mkdir(mode=0o700)
        with (out / "files.list").open("w") as manifest:
            for path in sorted(set(paths)):
                if any(char.isspace() for char in path):
                    raise ValueError(f"files.list cannot encode {path!r}")
                with fs.open(path) as source, (out / "content.tmp").open("wb") as target:
                    shutil.copyfileobj(source, target)
                with (out / "content.tmp").open("rb") as content:
                    digest = hashlib.file_digest(content, "sha256").hexdigest()
                (out / "content.tmp").replace(out / digest)
                manifest.write(f"{path} {digest}\n")
        cwd = json.loads((bundle / "launch.json").read_text())["cwd"]
        (out / "working-directory").write_text(cwd)
        out.rename(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("paths", nargs="+")
    args = parser.parse_args()
    package(args.bundle, args.destination, args.paths)
