#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Export a local image as a merged rootfs tar and native launch configuration."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from launch_config import launch_config


def export(image, destination, command):
    if destination.exists():
        raise FileExistsError(destination)
    image_info, = json.loads(subprocess.check_output(["docker", "image", "inspect", "--", image]))
    if (image_info["Os"], image_info["Architecture"]) != ("linux", "amd64"):
        raise ValueError("the R640 requires a linux/amd64 image")
    config = launch_config(image_info, command)
    # Create from the inspected immutable ID so a moving tag cannot mix the
    # launch configuration of one image with the filesystem of another.
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        bundle = Path(temp) / "bundle"
        bundle.mkdir(mode=0o700)
        container = subprocess.check_output(
            ["docker", "create", "--platform", "linux/amd64", "--network", "none", config["image_id"], *command], text=True
        ).strip()
        try:
            with (bundle / "rootfs.tar").open("xb") as archive:
                subprocess.run(["docker", "export", container], stdout=archive, check=True)
        finally:
            subprocess.run(["docker", "rm", "-v", container], stdout=subprocess.DEVNULL, check=True)
        (bundle / "launch.json").write_text(json.dumps(config, indent=2) + "\n")
        os.rename(bundle, destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("destination", type=Path)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    export(args.image, args.destination, args.command)
