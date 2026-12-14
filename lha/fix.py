"""Fix plans: reviewable first, applied only on request, and each fix can be rolled back.

A plan is a list of fixes; a fix is a list of steps. Every step states what it expects to find
(a file hash, an owner and mode, an exact line) and refuses if the system no longer matches.
If a step fails, the steps of that fix already done are undone, newest first.
"""

import hashlib
import json
import os
import posixpath
import re
import shutil
import subprocess
import tempfile
import time

from . import sources
from .audit import ROOT_GROUPS

OPT = "/opt/lha"
STATE = "/var/lib/linux-hardening-audit"
DROPIN = "90-linux-hardening-audit.conf"
RELOCATE = {"exec-writable", "venv-writable", "workdir-writable"}
SYSTEM_DIRS = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/etc/")


class Refused(Exception):
    pass


class Runner:
    """Runs commands on the real system. Input goes through stdin, never through a temp file path:
    `crontab FILE` silently truncates FILE paths longer than 99 characters on some cron versions."""

    def run(self, argv, data: bytes | None = None) -> tuple[int, bytes]:
        p = subprocess.run(argv, input=data, capture_output=True, check=False)
        return p.returncode, p.stdout + p.stderr


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def safe_name(s):
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", s).strip("-")[:60]


# ---------------------------------------------------------------- planning

def _system(path):
    return path.startswith(SYSTEM_DIRS)


def _app_dirs(findings, job_steps):
    """Directories to copy: the folder of each entry script, plus a writable virtualenv outside it."""
    weak_targets = {f.target for f in findings}
    dirs = []
    for step in job_steps:
        if step.role == "script" or (step.role == "program" and step.path in weak_targets):
            d = posixpath.dirname(step.path)
            if not _system(d + "/") and not any(d == x or d.startswith(x + "/") for x in dirs):
                dirs.append(d)
    for f in findings:
        if f.kind == "venv-writable" and not any(f.target.startswith(x + "/") for x in dirs):
            dirs.append(f.target)
    return dirs


def _rewrite(text, moves):
    for src, dst in moves.items():
        text = re.sub(re.escape(src) + r"(?=/|\s|$|\"|')", dst, text)
    return text


def _relocate_steps(root, job, findings):
    from .commands import chain

    steps_seen = [s for line in job.commands for s in chain(root, line, job.path, job.workdir)]
    dirs = _app_dirs(findings, steps_seen)
    if not dirs:
        return None, ["no entry script folder to copy; make these root-owned or move them to a root-owned "
                      "path and update what loads them: " + ", ".join(sorted({f.target for f in findings}))]
    label = job.name if job.kind == "systemd" else \
        f"cron-{posixpath.basename(job.file)}-{job.name.rsplit(':', 1)[1]}"
    base = f"{OPT}/{safe_name(label)}"
    moves = {d: f"{base}/{posixpath.basename(d)}" for d in dirs}
    outside = [f.target for f in findings if f.target and f.kind != "venv-writable"
               and not any(f.target == d or f.target.startswith(d + "/") for d in dirs)
               and f.role != "workdir"]
    if outside:
        return None, ["root also loads writable files outside the copied folders: " + ", ".join(sorted(set(outside)))]
    steps = [{"op": "copytree", "src": src, "dst": dst} for src, dst in moves.items()]
    notes = [f"the copy in {base} is a snapshot: deploy future changes there (root-owned), not to the old folder",
             "if the service writes files inside its own folder, give it StateDirectory= or a writable data path"]
    if job.kind == "systemd":
        body = ["# Written by linux-hardening-audit. It runs a root-owned copy instead of user-writable files.",
                "# Remove this file and run `systemctl daemon-reload` to go back (or: lha rollback).", "[Service]"]
        for key, lines in job.execs.items():
            body.append(f"{key}=")
            body += [f"{key}={_rewrite(c, moves)}" for c in lines]
        if job.workdir:
            body.append(f"WorkingDirectory={_rewrite(job.workdir, moves)}")
        dropin = f"/etc/systemd/system/{job.name}.d/{DROPIN}"
        steps += [{"op": "write", "path": dropin, "content": "\n".join(body) + "\n"},
                  {"op": "run", "argv": ["systemctl", "daemon-reload"], "undo": ["systemctl", "daemon-reload"]},
                  {"op": "run", "argv": ["systemctl", "restart", job.name], "undo": ["systemctl", "restart", job.name]}]
    else:
        new = _rewrite(job.line, moves)
        if job.file.startswith("/var/spool/cron/"):
            steps.append({"op": "crontab", "user": "root", "old": job.line, "new": new})
        else:
            steps.append({"op": "edit-line", "path": job.file, "old": job.line, "new": new,
                          "sha256": sha(root.read_bytes(job.file))})
    return steps, notes


def _secure_steps(root, path):
    info = root.info(path)
    return [{"op": "owner-mode", "path": path, "uid": 0, "gid": 0, "mode": info.mode & 0o7755,
             "expect": [info.uid, info.gid, info.mode & 0o7777]}]


def plan(root, findings) -> dict:
    fixes, by_job = [], {}
    jobs = {j.name: j for j in sources.systemd_jobs(root) + sources.cron_jobs(root)}
    for f in findings:
        if f.kind in RELOCATE and f.job in jobs and jobs[f.job].kind in ("systemd", "cron") \
                and not (f.kind == "exec-writable" and _system(f.target)):
            by_job.setdefault(f.job, []).append(f)
    for name, fs in by_job.items():
        steps, notes = _relocate_steps(root, jobs[name], fs)
        fixes.append({"title": f"run {name} from a root-owned copy", "findings": [f.id for f in fs],
                      "steps": steps or [], "notes": notes if steps else [], "manual": None if steps else notes})
    done_paths = set()
    for f in findings:
        if f.kind in RELOCATE and f.job in by_job and not (f.kind == "exec-writable" and _system(f.target)):
            continue
        if f.kind in ("definition-writable", "envfile-writable", "path-dir-writable", "exec-writable"):
            if f.path in done_paths:
                continue
            done_paths.add(f.path)
            if f.how == "owner" and f.kind == "path-dir-writable":
                fixes.append({"title": f"take {f.path} out of root's PATH", "findings": [f.id], "steps": [],
                              "notes": [], "manual": [f"{f.path} belongs to {f.who[0]}; edit {f.detail['path_from']}"]})
                continue
            fixes.append({"title": f"make {f.path} root-owned, no group/other write", "findings": [f.id],
                          "steps": _secure_steps(root, f.path), "notes": [], "manual": None})
        elif f.kind == "root-equivalent-group":
            user, group = f.who[0], f.detail["group"]
            fixes.append({"title": f"remove {user} from {group}", "findings": [f.id],
                          "steps": [{"op": "group-remove", "user": user, "group": group}],
                          "notes": [f"{group}: {ROOT_GROUPS[group]}",
                                    (f"logging out is not enough: while {user}'s systemd --user manager lives "
                                     f"(lingering, another session, tmux) new processes still get the group. "
                                     f"End them with `loginctl terminate-user {user}`, or reboot. "
                                     f"`lha verify-groups {user} {group}` lists processes that still have it.")],
                          "manual": None})
    for i, fx in enumerate(fixes):
        fx["id"] = hashlib.sha256(json.dumps([fx["title"], fx["steps"]], sort_keys=True).encode()).hexdigest()[:10]
        fx["n"] = i + 1
    return {"version": 1, "created": time.strftime("%Y-%m-%dT%H:%M:%S"), "fixes": fixes}


def plan_text(p) -> str:
    out = []
    for fx in p["fixes"]:
        out.append(f"[{fx['id']}] {fx['title']}" + ("   (manual)" if fx["manual"] else ""))
        for s in fx["steps"]:
            out.append("    " + describe(s))
        for n in fx["notes"] + (fx["manual"] or []):
            out.append(f"    note: {n}")
        out.append("")
    return "\n".join(out) if out else "nothing to fix\n"


def describe(s):
    op = s["op"]
    if op == "copytree":
        return f"copy {s['src']} -> {s['dst']} (root:root, no group/other write)"
    if op == "write":
        return f"write {s['path']}:\n" + "\n".join("        | " + ln for ln in s["content"].splitlines())
    if op == "run":
        return "run " + " ".join(s["argv"])
    if op == "crontab":
        return f"crontab -u {s['user']} (via stdin, exact line):\n        - {s['old']!r}\n        + {s['new']!r}"
    if op == "edit-line":
        return f"edit {s['path']} (exact line, backup kept):\n        - {s['old']!r}\n        + {s['new']!r}"
    if op == "owner-mode":
        uid, gid, mode = s["expect"]
        return f"chown 0:0 + chmod {s['mode'] & 0o7777:o} {s['path']} (was {uid}:{gid} {mode:o})"
    if op == "group-remove":
        return f"gpasswd -d {s['user']} {s['group']}"
    return op


# ---------------------------------------------------------------- applying

def _replace_line(data: bytes, old: str, new: str) -> bytes:
    """Replace exactly one line, compared byte for byte (leading whitespace included)."""
    lines = data.split(b"\n")
    hits = [i for i, ln in enumerate(lines) if ln == old.encode()]
    if len(hits) != 1:
        raise Refused(f"expected exactly one line equal to {old!r}, found {len(hits)}")
    lines[hits[0]] = new.encode()
    return b"\n".join(lines)


def _mkdirs(real_dir):
    """Create a directory and its missing parents; return the topmost one created (for undo)."""
    top, d = None, real_dir
    while not os.path.exists(d):
        top, d = d, os.path.dirname(d)
    os.makedirs(real_dir, exist_ok=True)
    return top


def _rmdirs(real_dir, top):
    """Undo _mkdirs: remove empty directories from real_dir up to top."""
    if not top:
        return
    d = real_dir
    while True:
        if os.path.isdir(d) and not os.listdir(d):
            os.rmdir(d)
        if d == top or len(d) <= len(top):
            return
        d = os.path.dirname(d)


def _atomic_write(root, path, data: bytes, like=None):
    real = root.real(path)
    fd, tmp = tempfile.mkstemp(prefix=".lha-", dir=os.path.dirname(real))   # O_EXCL: no planted symlink
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    if like and os.path.exists(root.real(like)):
        shutil.copymode(root.real(like), tmp)
    os.replace(tmp, real)


def _harden_tree(root, path):
    for d, dirs, files in os.walk(root.real(path)):
        for name in [""] + dirs + files:
            real = os.path.join(d, name) if name else d
            inner = path + real[len(root.real(path)):]
            if not os.path.islink(real):
                root.chmod(inner, os.lstat(real).st_mode & 0o7755)
            root.chown(inner, 0, 0)


def do_step(root, runner, s, backup_dir):
    """Apply one step; returns what undo needs."""
    op = s["op"]
    if op == "copytree":
        if root.exists(s["dst"]):
            raise Refused(f"{s['dst']} already exists")
        created = _mkdirs(os.path.dirname(root.real(s["dst"])))
        shutil.copytree(root.real(s["src"]), root.real(s["dst"]), symlinks=True)
        _harden_tree(root, s["dst"])
        return {"created": created}
    if op == "write":
        old = root.read_bytes(s["path"]) if root.exists(s["path"]) else None
        if old is not None:
            (backup_dir / "write.bak").write_bytes(old)
        created = _mkdirs(os.path.dirname(root.real(s["path"])))
        _atomic_write(root, s["path"], s["content"].encode())
        root.chmod(s["path"], 0o644)
        return {"existed": old is not None, "created": created}
    if op == "run":
        rc, out = runner.run(s["argv"])
        if rc != 0:
            raise Refused(f"{' '.join(s['argv'])} failed (rc={rc}): {out.decode(errors='replace')[:300]}")
        return {}
    if op == "crontab":
        rc, cur = runner.run(["crontab", "-l", "-u", s["user"]])
        if rc != 0:
            raise Refused(f"crontab -l failed (rc={rc})")
        (backup_dir / "crontab.bak").write_bytes(cur)
        rc, out = runner.run(["crontab", "-u", s["user"], "-"], _replace_line(cur, s["old"], s["new"]))
        if rc != 0:
            raise Refused(f"crontab install failed (rc={rc}): {out.decode(errors='replace')[:300]}")
        return {}
    if op == "edit-line":
        cur = root.read_bytes(s["path"])
        if sha(cur) != s["sha256"]:
            raise Refused(f"{s['path']} changed since the plan was made")
        (backup_dir / "edit.bak").write_bytes(cur)
        _atomic_write(root, s["path"], _replace_line(cur, s["old"], s["new"]), like=s["path"])
        return {}
    if op == "owner-mode":
        info = root.info(s["path"])
        if [info.uid, info.gid, info.mode & 0o7777] != s["expect"]:
            raise Refused(f"{s['path']} owner/mode changed since the plan was made")
        root.chown(s["path"], s["uid"], s["gid"])
        root.chmod(s["path"], s["mode"])
        return {}
    if op == "group-remove":
        rc, out = runner.run(["gpasswd", "-d", s["user"], s["group"]])
        if rc != 0:
            raise Refused(f"gpasswd failed (rc={rc}): {out.decode(errors='replace')[:300]}")
        root.forget_accounts()
        return {}
    raise Refused(f"unknown step {op}")


def undo_step(root, runner, s, rec, backup_dir):
    op = s["op"]
    if op == "copytree":
        shutil.rmtree(root.real(s["dst"]))
        root.removed_tree(s["dst"])
        _rmdirs(os.path.dirname(root.real(s["dst"])), rec.get("created"))
    elif op == "write":
        if rec.get("existed"):
            _atomic_write(root, s["path"], (backup_dir / "write.bak").read_bytes())
        else:
            os.unlink(root.real(s["path"]))
            _rmdirs(os.path.dirname(root.real(s["path"])), rec.get("created"))
    elif op == "run":
        rc, out = runner.run(s["undo"])
        if rc != 0:
            raise Refused(f"undo {' '.join(s['undo'])} failed (rc={rc})")
    elif op == "crontab":
        rc, cur = runner.run(["crontab", "-l", "-u", s["user"]])
        rc2, _ = runner.run(["crontab", "-u", s["user"], "-"], _replace_line(cur, s["new"], s["old"]))
        if rc or rc2:
            raise Refused("crontab undo failed")
    elif op == "edit-line":
        cur = root.read_bytes(s["path"])
        _atomic_write(root, s["path"], _replace_line(cur, s["new"], s["old"]), like=s["path"])
    elif op == "owner-mode":
        uid, gid, mode = s["expect"]
        root.chown(s["path"], uid, gid)
        root.chmod(s["path"], mode)
    elif op == "group-remove":
        rc, _ = runner.run(["gpasswd", "-a", s["user"], s["group"]])
        root.forget_accounts()
        if rc:
            raise Refused("gpasswd -a failed")


def apply(root, runner, p, only=None, log=print) -> int:
    """Apply every fix with steps (or only the ids given). Returns the number of fixes that failed."""
    from pathlib import Path

    failed = 0
    for fx in p["fixes"]:
        if not fx["steps"] or (only and fx["id"] not in only):
            continue
        record_path = Path(root.real(f"{STATE}/applied/{fx['id']}.json"))
        if record_path.exists():
            log(f"[{fx['id']}] already applied, skipped")
            continue
        backup = Path(root.real(f"{STATE}/backups/{fx['id']}"))
        done = []
        try:
            for i, s in enumerate(fx["steps"]):
                bdir = backup / str(i)
                bdir.mkdir(parents=True, exist_ok=True)
                done.append((s, do_step(root, runner, s, bdir), bdir))
        except (Refused, OSError) as e:
            failed += 1
            log(f"[{fx['id']}] FAILED: {e}")
            for s, rec, bdir in reversed(done):
                undo_step(root, runner, s, rec, bdir)
            log(f"[{fx['id']}] undone: {len(done)} step(s) reversed")
            continue
        record_path.parent.mkdir(parents=True, exist_ok=True)
        record_path.write_text(json.dumps({"fix": fx, "records": [r for _, r, _ in done],
                                           "applied": time.strftime("%Y-%m-%dT%H:%M:%S")}, indent=1))
        log(f"[{fx['id']}] APPLIED: {fx['title']}")
        for n in fx["notes"]:
            log(f"    note: {n}")
    return failed


def applied(root) -> list[str]:
    return [n[:-5] for n in root.listdir(f"{STATE}/applied") if n.endswith(".json")]


def rollback(root, runner, fix_id, log=print):
    from pathlib import Path

    record_path = Path(root.real(f"{STATE}/applied/{fix_id}.json"))
    if not record_path.exists():
        raise Refused(f"no applied fix {fix_id}")
    rec = json.loads(record_path.read_text())
    steps = rec["fix"]["steps"]
    for i in range(len(steps) - 1, -1, -1):
        undo_step(root, runner, steps[i], rec["records"][i], Path(root.real(f"{STATE}/backups/{fix_id}/{i}")))
    record_path.rename(record_path.with_suffix(".rolled-back"))
    log(f"[{fix_id}] ROLLED BACK: {rec['fix']['title']}")


def processes_with_group(root, user, group) -> list[int]:
    """PIDs of `user` whose credentials still carry `group` (read from /proc/<pid>/status)."""
    uid = root.users()[user][0]
    gid = root.groups()[group][0]
    pids = []
    for pid in root.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            status = root.read_text(f"/proc/{pid}/status")
        except OSError:
            continue
        fields = dict(ln.split(":", 1) for ln in status.splitlines() if ":" in ln)
        uids = fields.get("Uid", "").split()
        groups = fields.get("Groups", "").split()
        if uids and int(uids[0]) == uid and str(gid) in groups:
            pids.append(int(pid))
    return sorted(pids)
