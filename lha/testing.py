"""A fake root for tests and the demo: a folder whose ownership comes from a table, not from the disk.

Unprivileged users cannot create files owned by other users, so the table says who owns what.
Anything not listed is owned by root (0:0). Modes are real file modes on disk.
"""

import json
import os

from .root import Info, Root

TABLE = ".lha-owners.json"


class FakeRoot(Root):
    def __init__(self, base):
        super().__init__(base)
        path = os.path.join(self.base, TABLE)
        self.owners = {}
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.owners = {k: tuple(v) for k, v in json.load(f).items()}

    def info(self, path) -> Info:
        st = os.lstat(self.real(path))
        uid, gid = self.owners.get(path, (0, 0))
        return Info(uid, gid, st.st_mode)

    def chown(self, path, uid, gid):
        os.lstat(self.real(path))   # must exist
        if (uid, gid) == (0, 0):
            self.owners.pop(path, None)
        else:
            self.owners[path] = (uid, gid)
        self.save()

    def removed_tree(self, path):
        for p in [x for x in self.owners if x == path or x.startswith(path + "/")]:
            del self.owners[p]
        self.save()

    def save(self):
        with open(os.path.join(self.base, TABLE), "w", encoding="utf-8") as f:
            json.dump(self.owners, f, indent=1, sort_keys=True)


def build(base, files: dict, owners: dict | None = None) -> FakeRoot:
    """files: path -> text, or (text, mode); a path ending in "/" is a directory, ("->", target) a symlink."""
    for path, spec in files.items():
        real = base.rstrip("/") + path
        mode = None
        if isinstance(spec, tuple) and spec[0] == "->":
            os.makedirs(os.path.dirname(real), exist_ok=True)
            os.symlink(spec[1], real)
            continue
        if isinstance(spec, tuple):
            spec, mode = spec
        if path.endswith("/"):
            os.makedirs(real, exist_ok=True)
        else:
            os.makedirs(os.path.dirname(real), exist_ok=True)
            with open(real, "w", encoding="utf-8") as f:
                f.write(spec)
        if mode is not None:
            os.chmod(real, mode)
    root = FakeRoot(base)
    root.owners = {k.rstrip("/") or "/": tuple(v) for k, v in (owners or {}).items()}
    root.save()
    return root


class SimRunner:
    """Plays crontab, gpasswd and systemctl against a fake root, and records every call."""

    def __init__(self, root, fail=()):
        self.root = root
        self.calls = []
        self.fail = set(fail)   # commands (joined argv) that must fail

    def run(self, argv, data=None):
        self.calls.append((list(argv), data))
        if " ".join(argv) in self.fail:
            return 1, b"simulated failure"
        if argv[0] == "crontab":
            user = argv[argv.index("-u") + 1]
            spool = self.root.real(f"/var/spool/cron/crontabs/{user}")
            if argv[-1] == "-l" or "-l" in argv:
                return (0, open(spool, "rb").read()) if os.path.exists(spool) else (1, b"no crontab")
            if argv[-1] != "-":
                return 2, b"refusing a file argument: pipe through stdin"
            os.makedirs(os.path.dirname(spool), exist_ok=True)
            with open(spool, "wb") as f:
                f.write(data)
            return 0, b""
        if argv[0] == "gpasswd":
            flag, user, group = argv[1], argv[2], argv[3]
            path = self.root.real("/etc/group")
            lines = open(path, encoding="utf-8").read().split("\n")
            for i, ln in enumerate(lines):
                f = ln.split(":")
                if len(f) >= 4 and f[0] == group:
                    members = [m for m in f[3].split(",") if m]
                    if flag == "-d":
                        if user not in members:
                            return 3, b"not a member"
                        members.remove(user)
                    else:
                        members.append(user)
                    f[3] = ",".join(members)
                    lines[i] = ":".join(f)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines))
            return 0, b""
        return 0, b""   # systemctl, loginctl: nothing to simulate beyond the record
