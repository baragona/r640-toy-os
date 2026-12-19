#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Convert a local OCI layout or archive into a native Linux/amd64 payload."""
import argparse
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile

from launch_config import image_defaults
from package_files import package


def import_image(source, destination, tag=None, command=None):
    if destination.exists():
        raise FileExistsError(destination)
    transport = "oci" if source.is_dir() else "oci-archive"
    selected = f"{transport}:{source.resolve()}" + (f":{tag}" if tag else "")
    # Stage one immutable copy. Neither tool starts the image or contacts a daemon.
    with tempfile.TemporaryDirectory(dir=destination.parent) as work:
        root = Path(work)
        image = f"{root}/image:payload"
        subprocess.run(["skopeo", "--override-os", "linux", "--override-arch", "amd64",
                        "copy", "--preserve-digests", selected, "oci:" + image], check=True)
        raw = json.loads(subprocess.check_output(["skopeo", "inspect", "--config", "oci:" + image]))
        if (raw["os"], raw["architecture"]) != ("linux", "amd64"):
            raise ValueError("expected a linux/amd64 image")
        launch = image_defaults(raw.get("config") or {}, command)
        # umoci applies whiteouts, opaque directories and layer ordering.
        subprocess.run(["umoci", "unpack", "--rootless", "--image", image, root / "bundle"], check=True)
        with tarfile.open(root / "rootfs.tar", "w", dereference=False) as archive:
            archive.add(root / "bundle/rootfs", arcname=".")
        (root / "launch.json").write_text(json.dumps(launch))
        payload = root / "payload"
        package(root, payload, None)
        # Keep original layers and config separate from deployment overrides
        # and the current EFI loader's flattened compatibility files.
        (root / "image").rename(payload / "oci")
        (root / "launch.json").rename(payload / "launch.json")
        payload.rename(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--tag")
    parser.add_argument("--cmd", nargs=argparse.REMAINDER, help="replace Cmd, retaining Entrypoint")
    args = parser.parse_args()
    import_image(args.source, args.destination, args.tag, args.cmd)
