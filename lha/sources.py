"""Everything that runs as root on a schedule or as a service: systemd units and cron entries."""

import posixpath
import re
from dataclasses import dataclass, field

UNIT_DIRS = ["/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
             "/usr/lib/systemd/system", "/lib/systemd/system"]
SYSTEMD_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
CRON_PATH = "/usr/bin:/bin"
RUN_PARTS = ["/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"]
EXEC_KEYS = ("ExecStartPre", "ExecStart", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost")


@dataclass
class Job:
    kind: str                  # systemd | cron | run-parts
    name: str                  # unit name, or "file:line"
    file: str                  # where it is defined
    commands: list[str]        # command lines, as written
    path: str                  # PATH the commands run with
    workdir: str | None = None
    env_files: list[str] = field(default_factory=list)
    extra_files: list[str] = field(default_factory=list)   # drop-ins
    line: str | None = None    # cron: the exact line (for byte-exact edits)
    execs: dict = field(default_factory=dict)              # systemd: Exec* key -> command lines


def _unit_pairs(text):
    """(key, value) pairs of the [Service] section, in order."""
    pairs, section = [], None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("["):
            section = line
        elif section == "[Service]" and "=" in line:
            k, v = line.split("=", 1)
            pairs.append((k.strip(), v.strip()))
    return pairs


def _apply(vals, pairs):
    """systemd semantics: list settings accumulate and an empty assignment resets them; others: last wins."""
    for k, v in pairs:
        if v == "":
            vals[k] = []
        else:
            vals.setdefault(k, []).append(v)
    return vals


def systemd_jobs(root) -> list[Job]:
    jobs, seen = [], set()
    for d in UNIT_DIRS:
        for name in root.listdir(d):
            if not name.endswith(".service") or name in seen or name.endswith("@.service"):
                continue
            path = posixpath.join(d, name)
            if not root.is_file(path):
                continue
            seen.add(name)
            vals = _apply({}, _unit_pairs(root.read_text(path)))
            dropins = []
            for dd in UNIT_DIRS:
                conf_dir = posixpath.join(dd, name + ".d")
                for conf in root.listdir(conf_dir):
                    if conf.endswith(".conf"):
                        dropins.append(posixpath.join(conf_dir, conf))
            for conf in sorted(dropins, key=posixpath.basename):
                _apply(vals, _unit_pairs(root.read_text(conf)))
            user = (vals.get("User") or ["root"])[-1]
            if user not in ("root", "0") or (vals.get("DynamicUser") or ["no"])[-1] in ("yes", "true", "1"):
                continue
            cmds = [c for k in EXEC_KEYS for c in vals.get(k, [])]
            env_path = SYSTEMD_PATH
            for e in vals.get("Environment", []):
                m = re.search(r'(?:^|\s|")PATH=([^\s"]+)', e)
                if m:
                    env_path = m.group(1)
            jobs.append(Job("systemd", name, path, cmds, env_path, (vals.get("WorkingDirectory") or [None])[-1],
                            [f.lstrip("-") for f in vals.get("EnvironmentFile", [])], dropins,
                            execs={k: vals[k] for k in EXEC_KEYS if vals.get(k)}))
    return jobs


CRON_TIME = re.compile(r"^\s*(@\w+|(\S+\s+){4}\S+)\s+")


def _cron_file(root, path, has_user):
    jobs, cron_path = [], CRON_PATH
    for n, line in enumerate(root.read_text(path).split("\n"), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", line)
        if m:
            if m.group(1) == "PATH":
                cron_path = m.group(2).strip().strip('"')
            continue
        t = CRON_TIME.match(line)
        if not t:
            continue
        rest = line[t.end():]
        user = "root"
        if has_user:
            user, _, rest = rest.partition(" ")
            rest = rest.lstrip()
        if user != "root":
            continue
        jobs.append(Job("cron", f"{path}:{n}", path, [rest.split("%")[0]], cron_path, line=line))
    return jobs


def cron_jobs(root) -> list[Job]:
    jobs = []
    if root.is_file("/etc/crontab"):
        jobs += _cron_file(root, "/etc/crontab", True)
    for name in root.listdir("/etc/cron.d"):
        if not name.startswith(".") and root.is_file(f"/etc/cron.d/{name}"):
            jobs += _cron_file(root, f"/etc/cron.d/{name}", True)
    for spool_dir in ("/var/spool/cron/crontabs", "/var/spool/cron"):
        if "root" in root.listdir(spool_dir) and root.is_file(f"{spool_dir}/root"):   # listdir notes "unreadable"
            jobs += _cron_file(root, f"{spool_dir}/root", False)
    for d in RUN_PARTS:
        for name in root.listdir(d):
            p = f"{d}/{name}"
            if root.is_file(p) and root.info(root.resolve(p)).mode & 0o111 and re.fullmatch(r"[A-Za-z0-9_-]+", name):
                jobs.append(Job("run-parts", p, d, [p], CRON_PATH))
    return jobs


def root_paths(root) -> dict[str, str]:
    """PATH strings root commands run with, and where each one comes from."""
    out = {SYSTEMD_PATH: "systemd default", CRON_PATH: "cron default"}
    if root.is_file("/etc/environment"):
        for line in root.read_text("/etc/environment").splitlines():
            m = re.match(r'^\s*PATH\s*=\s*"?([^"]+)"?\s*$', line)
            if m:
                out.setdefault(m.group(1), "/etc/environment")
    for job in cron_jobs(root) + systemd_jobs(root):
        out.setdefault(job.path, job.file)
    return out
