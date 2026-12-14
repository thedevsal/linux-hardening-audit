"""Read a system through one object, so the same audit runs on `/` or on a fake root in tests.

Every path the rest of the code sees is an absolute path *inside* the audited system ("/etc/crontab");
`Root.real()` maps it to the file on disk. Symlinks are resolved inside the root too.
"""

import os
import posixpath
import stat
from dataclasses import dataclass


@dataclass(frozen=True)
class Info:
    uid: int
    gid: int
    mode: int

    @property
    def is_dir(self):
        return stat.S_ISDIR(self.mode)

    @property
    def is_link(self):
        return stat.S_ISLNK(self.mode)


class Root:
    def __init__(self, base="/"):
        self.base = os.path.abspath(base)
        self._users = None
        self._groups = None
        self.unreadable: set[str] = set()   # paths the audit could not read (not running as root)

    # paths
    def real(self, path: str) -> str:
        """The file on disk. Under a non-/ base, symlinks in the parent directories are resolved inside the
        base first, so an absolute link such as /bin -> /usr/bin can never reach the host's files."""
        path = posixpath.normpath("/" + path.lstrip("/"))
        if self.base == "/":
            return path
        if path == "/":
            return self.base
        parent = self.resolve(posixpath.dirname(path))
        return self._raw(posixpath.join(parent, posixpath.basename(path)))

    def _raw(self, path):
        return self.base + ("" if path == "/" else path)

    def exists(self, path):
        return os.path.lexists(self.real(path))

    def is_file(self, path):
        return os.path.isfile(self.real(self.resolve(path)))

    def is_dir(self, path):
        return os.path.isdir(self.real(self.resolve(path)))

    def listdir(self, path):
        try:
            return sorted(os.listdir(self.real(path)))
        except (FileNotFoundError, NotADirectoryError):
            return []
        except PermissionError:
            self.unreadable.add(path)
            return []

    def readlink(self, path):
        target = os.readlink(self._raw(path) if self.base != "/" else path)
        return posixpath.normpath(target if target.startswith("/") else posixpath.join(posixpath.dirname(path), target))

    def resolve(self, path, depth=0):
        """Follow symlinks in every component, inside the root."""
        if depth > 40:
            raise OSError(f"symlink loop at {path}")
        out = "/"
        for part in posixpath.normpath(path).strip("/").split("/"):
            if not part:
                continue
            nxt = posixpath.join(out, part)
            if os.path.islink(self._raw(nxt) if self.base != "/" else nxt):
                nxt = self.resolve(self.readlink(nxt), depth + 1)
            out = nxt
        return out

    # contents
    def read_bytes(self, path):
        with open(self.real(path), "rb") as f:
            return f.read()

    def read_text(self, path, limit=2_000_000):
        try:
            with open(self.real(path), "rb") as f:
                return f.read(limit).decode("utf-8", "replace")
        except PermissionError:
            self.unreadable.add(path)
            return ""

    # ownership
    def info(self, path) -> Info:
        st = os.lstat(self.real(path))
        return Info(st.st_uid, st.st_gid, st.st_mode)

    def chown(self, path, uid, gid):
        os.lchown(self.real(path), uid, gid)

    def removed_tree(self, path):
        """Called after a tree was deleted (ownership lives on disk here: nothing to do)."""

    def chmod(self, path, mode):
        os.chmod(self.real(path), mode)

    # accounts
    def users(self) -> dict[str, tuple[int, int]]:
        """name -> (uid, primary gid), from the root's /etc/passwd."""
        if self._users is None:
            self._users = {}
            for line in self._lines("/etc/passwd"):
                f = line.split(":")
                if len(f) >= 4 and f[2].isdigit() and f[3].isdigit():
                    self._users[f[0]] = (int(f[2]), int(f[3]))
        return self._users

    def groups(self) -> dict[str, tuple[int, list[str]]]:
        """name -> (gid, listed members), from the root's /etc/group."""
        if self._groups is None:
            self._groups = {}
            for line in self._lines("/etc/group"):
                f = line.split(":")
                if len(f) >= 4 and f[2].isdigit():
                    self._groups[f[0]] = (int(f[2]), [m for m in f[3].split(",") if m])
        return self._groups

    def forget_accounts(self):
        self._users = self._groups = None

    def user_name(self, uid):
        return next((n for n, (u, _) in self.users().items() if u == uid), f"uid {uid}")

    def group_members(self, gid) -> list[str]:
        """Everyone in a group: listed members plus users whose primary group it is."""
        names = set()
        for _, (g, members) in self.groups().items():
            if g == gid:
                names.update(members)
        names.update(n for n, (_, pg) in self.users().items() if pg == gid)
        return sorted(names)

    def _lines(self, path):
        try:
            return [ln for ln in self.read_text(path).splitlines() if ln and not ln.startswith("#")]
        except FileNotFoundError:
            return []
