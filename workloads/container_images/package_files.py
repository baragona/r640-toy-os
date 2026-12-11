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


def write_launch_vector(path, items):
    if any(not isinstance(item, str) or any(c in item for c in "\r\n\0") for item in items):
        raise ValueError("launch argument or environment entry cannot be encoded as one line")
    path.write_bytes(b"".join(item.encode() + b"\n" for item in items))


def package(bundle, destination, paths, executable=None, argv=None):
    if destination.exists():
        raise FileExistsError(destination)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp, tarfile.open(bundle / "rootfs.tar") as tar:
        fs = ImageFiles(tar)
        out = Path(tmp) / "payload"
        out.mkdir(mode=0o700)
        config = json.loads((bundle / "launch.json").read_text())
        if executable is not None:
            if executable not in paths or not Path(executable).is_absolute():
                raise ValueError("executable must be an absolute guest path included in the package")
            program = Path(executable).name
            if program in {"files.list", "working-directory", "content.tmp", "service-hosts", "container-exec.argv"} or (
                    len(program) == 64 and all(c in "0123456789abcdef" for c in program)):
                raise ValueError("executable name collides with package metadata")
            command = config["argv"] if argv is None else argv
            if not command or not command[0]:
                raise ValueError("empty launch command")
        with (out / "files.list").open("w") as manifest:
            for path in sorted(set(paths)):
                if any(char.isspace() for char in path):
                    raise ValueError(f"files.list cannot encode {path!r}")
                with fs.open(path) as source, (out / "content.tmp").open("wb") as target:
                    shutil.copyfileobj(source, target)
                with (out / "content.tmp").open("rb") as content:
                    digest = hashlib.file_digest(content, "sha256").hexdigest()
                (out / "content.tmp").replace(out / digest)
                if path == executable:
                    program_digest = digest
                manifest.write(f"{path} {digest}\n")
        if executable is not None:
            (out / program).hardlink_to(out / program_digest)
            (out / (program + ".path")).write_text(executable)
            write_launch_vector(out / (program + ".argv"), command)
            write_launch_vector(out / (program + ".env"), config["env"])
        cwd = config["cwd"]
        (out / "working-directory").write_text(cwd)
        out.rename(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("paths", nargs="+")
    parser.add_argument("--executable", help="absolute guest executable to embed for launch")
    parser.add_argument("--argv", nargs=argparse.REMAINDER, help="override image argv, including argv[0]")
    args = parser.parse_args()
    if args.argv is not None and not args.executable:
        parser.error("--argv requires --executable")
    package(args.bundle, args.destination, args.paths, args.executable, args.argv)
