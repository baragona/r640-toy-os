#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Package selected image files for the toy OS's existing files.list loader."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import tarfile
import tempfile

from image_files import ImageFiles


def write_launch_vector(path, items):
    if any(not isinstance(item, str) or any(c in item for c in "\r\n\0") for item in items):
        raise ValueError("launch argument or environment entry cannot be encoded as one line")
    path.write_bytes(b"".join(item.encode() + b"\n" for item in items))


class UnpackedImage:
    """Consume a disposable umoci staging tree without a second tar."""
    def __init__(self, root):
        self.root = root

    def __iter__(self):
        def failed(error):
            raise error

        # gettarinfo uses lstat and records hard links without reading payloads.
        with tarfile.open(os.devnull, "w", dereference=False) as metadata:
            for directory, dirs, files in os.walk(self.root, onerror=failed, followlinks=False):
                if Path(directory) == self.root:
                    yield metadata.gettarinfo(directory, ".")
                for name in dirs + files:
                    path = Path(directory) / name
                    entry = metadata.gettarinfo(path, str(path.relative_to(self.root)))
                    if entry is not None:
                        yield entry

    def extractfile(self, member):
        # ImageFiles resolves links in the guest namespace first.
        if not member.isfile():
            raise ValueError("expected regular image file")
        return (self.root / member.name).open("rb")


def package(bundle, destination, paths, executable=None, argv=None):
    with tarfile.open(bundle / "rootfs.tar") as tar:
        write_package(bundle, destination, paths, executable, argv, ImageFiles(tar))


def consume_staging_tree(bundle, destination):
    """Release each staged file after copying it into the payload."""
    source = UnpackedImage(bundle / "bundle/rootfs")
    write_package(bundle, destination, None, None, None, ImageFiles(source))


def write_package(bundle, destination, paths, executable, argv, fs):
    if destination.exists():
        raise FileExistsError(destination)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        out = Path(tmp) / "payload"
        out.mkdir(mode=0o700)
        config = json.loads((bundle / "launch.json").read_text())
        whole_image = paths is None
        if whole_image:
            executable = fs.entrypoint(config)
            symlinks = {}
            paths = set(fs.paths(symlinks))
            (out / "symlinks.json").write_text(json.dumps(symlinks, sort_keys=True))
        if executable is not None:
            if executable not in paths or not Path(executable).is_absolute():
                raise ValueError("executable must be an absolute guest path included in the package")
            command = config["argv"] if argv is None else argv
            if not command or not command[0]:
                raise ValueError("empty launch command")
            # Resolve immutable script headers at packaging time, before the ELF loader runs.
            seen = set()
            while True:
                with fs.open(executable) as source:
                    header = source.read(256)
                if not header.startswith(b"#!"):
                    break
                header = header.split(b"\n", 1)[0]
                if executable in seen or len(seen) == 4:
                    raise ValueError("script interpreter nesting limit exceeded")
                seen.add(executable)
                if len(header) == 256:
                    raise ValueError("script interpreter line exceeds package limit")
                line = header[2:].strip(b" \t")
                fields = re.split(rb"[ \t]+", line, maxsplit=1)
                interpreter = fields[0].decode()
                if not interpreter.startswith("/") or interpreter not in paths:
                    raise ValueError("script interpreter must be an absolute packaged path")
                command = [interpreter, *(field.decode() for field in fields[1:]), executable, *command[1:]]
                executable = interpreter
            program = "image-init" if whole_image else Path(executable).name
            # ELF64, little endian, EM_X86_64. The loader checks the segments.
            if whole_image and (header[:6] != b"\x7fELF\x02\x01" or header[18:20] != b"\x3e\x00"
                                or not fs.resolve(executable).mode & 0o111):
                raise ValueError("expected an executable Linux/amd64 ELF or script interpreter")
            if program in {"files.list", "working-directory", "content.tmp", "service-hosts", "container-exec.argv", "directories.list", "executables.list"} or (
                    len(program) == 64 and all(c in "0123456789abcdef" for c in program)):
                raise ValueError("executable name collides with package metadata")
        digests = {}
        executables = []
        directories = []
        with (out / "files.list").open("w") as manifest:
            for path in sorted(set(paths)):
                if path[-1:].isspace() or any(ord(c) < 32 or c in "\x85\u2028\u2029" for c in path):
                    raise ValueError(f"files.list cannot encode {path!r}")
                member = fs.resolve(path)
                if member.isdir():
                    directories.append(path)
                    continue
                if member.mode & 0o111:
                    executables.append(path)
                if member.name not in digests:
                    with fs.open(path) as source, (out / "content.tmp").open("wb") as target:
                        shutil.copyfileobj(source, target)
                    with (out / "content.tmp").open("rb") as content:
                        digest = hashlib.file_digest(content, "sha256").hexdigest()
                    (out / "content.tmp").replace(out / digest)
                    digests[member.name] = digest
                    # Subsequent aliases use the digest. Release staging space
                    # only for the disposable tree owned by import_image.
                    if isinstance(fs.archive, UnpackedImage):
                        (fs.archive.root / member.name).unlink()
                digest = digests[member.name]
                if path == executable:
                    program_digest = digest
                manifest.write(f"{path} {digest}\n")
        if executables:
            write_launch_vector(out / "executables.list", executables)
        if directories:
            write_launch_vector(out / "directories.list", directories)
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
