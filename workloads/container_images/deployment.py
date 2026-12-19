# SPDX-License-Identifier: GPL-2.0-only
"""Apply host-selected launch settings to a transient image view."""
import os
from pathlib import Path, PurePosixPath
import stat


def merge_environment(defaults, overrides):
    if not isinstance(overrides, dict):
        raise ValueError("expected a JSON object of environment strings")
    values = dict(item.split(b"=", 1) for item in defaults)
    for name, value in overrides.items():
        if not name or "=" in name or "\0" in name or not isinstance(value, str) or "\0" in value:
            raise ValueError("invalid deployment environment")
        values[name.encode()] = value.encode()
    return [key + b"=" + value for key, value in values.items()]


def snapshot_mounts(mounts, rows, directories, links, programs, executable):
    """Snapshot disjoint directory trees. Never follow a link into the host."""
    files = dict(rows)
    commands = set(programs)
    targets = []
    for source, target in mounts:
        root = PurePosixPath(target)
        if (root.anchor != "/" or not root.name or str(root) != target
                or ".." in root.parts or "\0" in target):
            raise ValueError("mount target must be a canonical absolute subdirectory")
        if any(t == root or t in root.parents or root in t.parents for t in targets):
            raise ValueError("overlapping mount targets")
        if any(str(p) in files or str(p) in links for p in (root, *root.parents)):
            raise ValueError("mount target crosses an image file or symlink")
        targets.append(root)

        def covered(name):
            return name == target or name.startswith(target + "/")

        if covered(executable):
            raise ValueError("mount hides the launch executable")
        files = {k: v for k, v in files.items() if not covered(k)}
        directories = {d for d in directories if not covered(d)}
        links = {k: v for k, v in links.items() if not covered(k)}
        commands = {p for p in commands if not covered(p)}
        for name, path, mode in snapshot_tree(Path(source).absolute(), root):
            if stat.S_ISDIR(mode):
                directories.add(name)
            elif stat.S_ISLNK(mode):
                links[name] = os.readlink(path)
            elif stat.S_ISREG(mode):
                files[name] = str(path)
                if mode & 0o111:
                    commands.add(name)
            else:
                raise ValueError(f"unsupported mounted file type at {name}")
    return list(files.items()), directories, links, sorted(commands)


def snapshot_tree(source, target):
    if not stat.S_ISDIR(source.lstat().st_mode):
        raise ValueError("mount source must be a directory")
    pending = [(source, target)]
    while pending:
        path, guest = pending.pop()
        mode = path.lstat().st_mode
        yield str(guest), path, mode
        if stat.S_ISDIR(mode):
            pending.extend((item, guest / item.name) for item in path.iterdir())
