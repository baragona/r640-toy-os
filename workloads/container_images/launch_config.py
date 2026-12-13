#!/usr/bin/env python3
"""Resolve the image-owned portion of a native workload launch on the build host."""
import argparse
import json
import subprocess


def launch_config(image, command):
    return {"image_id": image["Id"], **image_defaults(image["Config"], command)}


def image_defaults(config, command):
    argv = (config.get("Entrypoint") or []) + (command or config.get("Cmd") or [])
    if not argv:
        raise ValueError("image and caller supplied no executable")
    return {
        "argv": argv,
        "env": config.get("Env") or [],
        "cwd": config.get("WorkingDir") or "/",
        "user": config.get("User") or "",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    raw = subprocess.check_output(["docker", "image", "inspect", "--", args.image])
    print(json.dumps(launch_config(json.loads(raw)[0], args.command)))


if __name__ == "__main__":
    main()
