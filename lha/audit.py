"""Read-only audit: privilege-escalation paths from non-root users to root on one server."""

import hashlib
import posixpath
import stat
from dataclasses import asdict, dataclass, field

from . import commands, sources
from .writable import Weak, chain, writers

ROOT_GROUPS = {
    "docker": "can start a container with the host's / mounted, as root",
    "lxd": "can start a privileged container with the host's / mounted",
    "lxc": "can start a privileged container with the host's / mounted",
    "libvirt": "can define a VM with the host's disks attached",
    "disk": "can read and write raw disks, including the root filesystem",
}
SEVERITY = {"critical": 3, "high": 2, "medium": 1, "info": 0}
VENV_SCAN_LIMIT = 20000


@dataclass
class Finding:
    severity: str
    kind: str
    title: str
    path: str                 # the writable thing
    who: list[str]
    how: str
    job: str | None = None    # the unit or cron entry that makes it matter
    job_kind: str | None = None
    target: str | None = None # what root runs or loads through it
    role: str | None = None
    detail: dict = field(default_factory=dict)

    @property
    def id(self):
        return hashlib.sha256(f"{self.kind}|{self.path}|{self.job}|{self.target}".encode()).hexdigest()[:10]

    def to_dict(self):
        return {"id": self.id, **asdict(self)}


ROLE_TITLE = {"program": "root runs a program", "script": "root runs a script",
              "interpreter": "root runs an interpreter",
              "module": "root imports a Python module", "sourced": "root sources a shell file",
              "workdir": "root runs in a working directory", "definition": "the definition of a root job",
              "envfile": "the EnvironmentFile of a root service"}


def _finding(kind, sev, weak: list[Weak], job, target, role, **detail):
    title = f"{ROLE_TITLE[role]} that a non-root user can change"
    if role == "envfile":
        title += " (PATH, PYTHONPATH, LD_PRELOAD...)"
    return Finding(sev, kind, title, target, sorted({u for w in weak for u in w.who}), weak[0].how, job.name,
                   job.kind, target, role, {"weak": [{"path": w.path, "how": w.how, "who": list(w.who)} for w in weak],
                                             **detail})


def venv_writable(root, venv):
    """Writable entries anywhere inside a virtualenv (site-packages is code root imports)."""
    hits, n, stack = [], 0, [venv]
    while stack and n < VENV_SCAN_LIMIT:
        d = stack.pop()
        for name in root.listdir(d):
            p = posixpath.join(d, name)
            n += 1
            info = root.info(p)
            w = writers(root, p, info)
            if w:
                hits.append(Weak(p, w[0], w[1], venv))
            if info.is_dir and not info.is_link:
                stack.append(p)
    return hits


def audit_job(root, job) -> list[Finding]:
    out = []
    for f in [job.file] + job.extra_files:
        weak = chain(root, f)
        if weak:
            out.append(_finding("definition-writable", "critical", weak, job, f, "definition"))
    for f in job.env_files:
        weak = chain(root, f) if root.exists(f) else []
        if weak:
            out.append(_finding("envfile-writable", "critical", weak, job, f, "envfile"))
    for line in job.commands:
        for step in commands.chain(root, line, job.path, job.workdir):
            if step.role == "path-dir":
                continue   # reported once per PATH, below
            if step.role == "venv":
                weak = chain(root, step.path) + venv_writable(root, step.path)
                if weak:
                    f = _finding("venv-writable", "critical", weak[:20], job, step.path, "interpreter", command=line,
                                 writable_entries=len(weak))
                    f.title = "virtualenv of a root job can be modified (site-packages is code root imports)"
                    out.append(f)
                continue
            weak = chain(root, step.path) if root.exists(step.path) else []
            if weak:
                kind, sev = ("workdir-writable", "high") if step.role == "workdir" else ("exec-writable", "critical")
                out.append(_finding(kind, sev, weak, job, step.path, step.role, command=line))
    return out


def audit_path_dirs(root):
    out, seen = [], set()
    for path_var, origin in sources.root_paths(root).items():
        for d in path_var.split(":"):
            if not d.startswith("/") or d in seen or not root.exists(d):
                continue
            seen.add(d)
            weak = chain(root, d)
            info = root.info(root.resolve(d))
            if info.mode & stat.S_IWOTH and info.mode & stat.S_ISVTX:   # sticky does not stop new names
                weak.append(Weak(d, ("everyone",), "world", d))
            if weak:
                out.append(Finding("high", "path-dir-writable", "directory in root's PATH is writable: a new "
                                   "file there can shadow a command root runs", d,
                                   sorted({u for w in weak for u in w.who}), weak[0].how, None, None, d, "path-dir",
                                   {"path_from": origin, "weak": [{"path": w.path, "how": w.how, "who": list(w.who)}
                                                                  for w in weak]}))
    return out


def audit_groups(root):
    out = []
    for name, why in ROOT_GROUPS.items():
        if name not in root.groups():
            continue
        gid = root.groups()[name][0]
        for user in root.group_members(gid):
            if root.users().get(user, (None,))[0] in (0, None):
                continue
            out.append(Finding("high", "root-equivalent-group", f"member of '{name}': {why}", f"group:{name}",
                               [user], "group", detail={"group": name}))
    return out


def run(root) -> list[Finding]:
    jobs = sources.systemd_jobs(root) + sources.cron_jobs(root)
    found = []
    for job in jobs:
        found += audit_job(root, job)
    found += audit_path_dirs(root) + audit_groups(root)
    unique = {}
    for f in found:
        unique.setdefault(f.id, f)
    return sorted(unique.values(), key=lambda f: (-SEVERITY[f.severity], f.kind, f.path, f.job or ""))


def summary(findings):
    counts = {s: 0 for s in SEVERITY}
    for f in findings:
        counts[f.severity] += 1
    return counts
