"""Who, other than root, can change a path: the file itself, or any directory above it."""

import posixpath
import stat
from dataclasses import dataclass


@dataclass(frozen=True)
class Weak:
    path: str           # the component that is writable
    who: tuple          # user names, or ("everyone",)
    how: str            # owner | group | world
    target: str         # the path whose chain it is in


def writers(root, path, info=None) -> tuple[tuple, str] | None:
    """(who, how) if a non-root user can modify this one inode, else None."""
    info = info or root.info(path)
    if info.is_link:   # a symlink's own mode means nothing; its directory and its target are checked
        return None
    if info.uid != 0:
        return (root.user_name(info.uid),), "owner"
    if info.mode & stat.S_IWOTH and not (info.is_dir and info.mode & stat.S_ISVTX):
        return ("everyone",), "world"
    if info.mode & stat.S_IWGRP:
        members = tuple(m for m in root.group_members(info.gid) if root.users().get(m, (0,))[0] != 0)
        if members:
            return members, "group"
    return None


def chain(root, path, seen=None) -> list[Weak]:
    """Weak points of a path: the file, every parent directory, and every symlink along the way."""
    seen = set() if seen is None else seen
    if path in seen:
        return []
    seen.add(path)
    out = []
    parts = posixpath.normpath(path).strip("/").split("/")
    cur = "/"
    for i, part in enumerate([""] + [p for p in parts if p]):
        cur = posixpath.join(cur, part) if part else "/"
        if not root.exists(cur):
            break
        info = root.info(cur)
        w = writers(root, cur, info)
        if w:
            out.append(Weak(cur, w[0], w[1], path))
        if info.is_link:
            rest = "/".join(parts[i:])
            target = root.readlink(cur)
            out += chain(root, posixpath.join(target, rest) if rest else target, seen)
            break
    return out
