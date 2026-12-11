# SPDX-License-Identifier: GPL-2.0-only
"""Read files using guest path semantics without extracting an image on the host."""
from collections import deque
from pathlib import PurePosixPath


class ImageFiles:
    def __init__(self, archive):
        self.archive = archive
        self.members = {}
        for member in archive:
            name = PurePosixPath(member.name)
            if name.is_absolute() or ".." in name.parts:
                raise ValueError(f"invalid archive member {member.name!r}")
            self.members[name.parts] = member

    def resolve(self, path):
        path = PurePosixPath(path)
        if not path.is_absolute():
            raise ValueError("guest path must be absolute")
        pending = deque(path.parts[1:])
        resolved = []
        links = 0
        while pending:
            part = pending.popleft()
            if part == "..":
                if resolved:
                    resolved.pop()
                continue
            resolved.append(part)
            member = self.members.get(tuple(resolved))
            if member is None:
                raise FileNotFoundError(str(path))
            if member.issym() or member.islnk():
                links += 1
                if links > 40:
                    raise ValueError(f"too many links resolving {path}")
                target = PurePosixPath(member.linkname)
                resolved.pop()
                if target.is_absolute() or member.islnk():
                    resolved.clear()
                pending.extendleft(reversed(target.parts[1:] if target.is_absolute() else target.parts))
            elif pending and not member.isdir():
                raise NotADirectoryError(member.name)
        member = self.members.get(tuple(resolved))
        if member is None:
            raise FileNotFoundError(str(path))
        return member

    def open(self, path):
        member = self.resolve(path)
        if not member.isfile():
            raise ValueError(f"expected a regular image file at {path}")
        return self.archive.extractfile(member)
