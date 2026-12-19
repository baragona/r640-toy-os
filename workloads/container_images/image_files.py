# SPDX-License-Identifier: GPL-2.0-only
"""Read files using guest path semantics without extracting an image on the host."""
from collections import defaultdict, deque
from pathlib import PurePosixPath
import posixpath


class SymlinkLoop(ValueError):
    pass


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
                    raise SymlinkLoop(f"too many links resolving {path}")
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

    def paths(self, symlinks=None):
        """Expose directory aliases such as /bin -> usr/bin in the flat image."""
        children = defaultdict(list)
        for key in self.members:
            if key:
                children[key[:-1]].append(key[-1])
        pending = [("/", (), frozenset())]
        while pending:
            prefix, parent, ancestors = pending.pop()
            for name in children[parent]:
                path = prefix + name
                entry = self.members[parent + (name,)]
                if symlinks is not None and entry.issym():
                    symlinks[path] = entry.linkname
                try:
                    member = self.resolve(path)
                except (FileNotFoundError, NotADirectoryError, SymlinkLoop):
                    continue  # A dangling link has no readable payload.
                if member.isfile():
                    yield path
                elif member.isdir():
                    target = PurePosixPath(member.name).parts
                    if target not in ancestors and target != parent:
                        yield path
                        pending.append((path + "/", target, ancestors | {parent}))

    def entrypoint(self, config):
        name = config["argv"][0]
        env = dict(item.split("=", 1) for item in config["env"])
        search = [""] if "/" in name else env.get("PATH", "/usr/local/bin:/usr/bin:/bin").split(":")
        for directory in search:
            path = posixpath.normpath(posixpath.join(config["cwd"], directory, name))
            try:
                member = self.resolve(path)
            except (FileNotFoundError, NotADirectoryError, SymlinkLoop):
                continue
            if member.isfile() and member.mode & 0o111:
                return path
        raise ValueError("image command does not resolve to an executable")
