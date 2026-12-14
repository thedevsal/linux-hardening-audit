# linux-hardening-audit

[![ci](https://github.com/thedevsal/linux-hardening-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/thedevsal/linux-hardening-audit/actions/workflows/ci.yml)

Find, and safely fix, the ways a normal user can become root on a single Linux server.

The common way in is not an exploit. It is something root runs that a user can still edit:
a backup script in someone's home folder, a service whose virtualenv is group-writable, an
`EnvironmentFile` owned by the app user, a directory in root's `PATH` anyone can write to, or a
user in the `docker` group. `lha` walks the **whole execution chain** of every root job and reports
each link a non-root user can change, then writes a fix plan you review before anything is touched.

```mermaid
flowchart LR
    J[root jobs<br/>systemd units + drop-ins<br/>/etc/crontab, cron.d, root crontab<br/>cron.daily ...] --> C[execution chain<br/>program via PATH, #! interpreter,<br/>script, Python imports, venv,<br/>sourced files, WorkingDirectory,<br/>EnvironmentFile, the unit file]
    C --> W{for every link:<br/>file + every parent dir + symlink targets<br/>owner / group / world writable<br/>by a non-root user?}
    P[root PATH dirs] --> W
    G[docker / lxd / lxc /<br/>libvirt / disk members] --> F
    W --> F[findings<br/>JSON + report]
    F --> PL[fix plan<br/>reviewable, nothing changed]
    PL -->|--apply| A[apply: each step checks the system<br/>still matches what was reviewed]
    A -->|step fails| U[undo that fix, newest step first]
    A --> R[(records + backups<br/>lha rollback ID)]
```

## What it checks

| finding | severity | example |
|---|---|---|
| `exec-writable` | critical | `ExecStart=/usr/bin/python3 /home/alice/tools/backup.py`, and `backup.py` (or `helpers.py` it imports, or `/home/alice`) belongs to alice |
| `venv-writable` | critical | root runs `/opt/metrics/venv/bin/python` and `site-packages` is group-writable |
| `envfile-writable` | critical | `EnvironmentFile=/etc/default/app` owned by the app user: `LD_PRELOAD=` is one line away |
| `definition-writable` | critical | a unit file, drop-in or cron file that a group member can edit |
| `workdir-writable` | high | `cd /home/alice/jobs && ./sync.sh` in root's crontab |
| `path-dir-writable` | high | `/opt/tools/bin` (mode 777) in root's `PATH`: a new `tar` there runs as root. Sticky bits do not help here |
| `root-equivalent-group` | high | alice in `docker`, `lxd`, `lxc`, `libvirt` or `disk` |

"Writable by a non-root user" means: owned by a non-root user, or group-writable with a non-root
member (listed members and users whose primary group it is), or world-writable. A sticky
world-writable directory (`/tmp`) does not expose root's own files inside it, but does count for
`PATH`. Each finding lists every weak link, so you can see *why* (`/home/alice` is alice's, so she
can rename `tools/` even if `backup.py` were root's).

## Run it

Linux, Python 3.11+, no dependencies. The audit is read-only and works as any user; run it as root
to see everything (unreadable paths are listed, never silently skipped).

```
pip install -e ".[dev]"
lha audit                       # report; exit 1 if anything high or critical is found
lha audit --json findings.json
lha fix --out plan.json         # the plan; nothing is changed
sudo lha fix --plan plan.json --apply          # apply exactly the reviewed plan
sudo lha fix --plan plan.json --apply --only a93066750b
sudo lha rollback a93066750b    # or: lha rollback --all
lha verify-groups alice docker  # processes that still carry a removed group
```

`--root /mnt/image` audits a mounted system image.

## The fixes

| finding | fix | rollback |
|---|---|---|
| a root service runs user-writable code | copy the app folder (and a writable venv) to `/opt/lha/<unit>/`, root-owned, no group/other write; a drop-in `90-linux-hardening-audit.conf` resets `ExecStart=` and points it (and `WorkingDirectory=`) at the copy; `daemon-reload`, restart | delete the drop-in and the copy, `daemon-reload`, restart |
| a root cron job runs user-writable code | same copy; the cron line is rewritten. Root's crontab goes through `crontab -u root -` (stdin); `/etc/crontab` and `cron.d` files are edited in place with a backup | the reverse line edit |
| unit file, `EnvironmentFile`, root-owned file or PATH dir writable | `chown root:root`, remove group/other write | the recorded owner and mode |
| member of a root-equivalent group | `gpasswd -d user group` | `gpasswd -a user group` |
| anything it cannot do safely | marked **manual** in the plan, with the reason | - |

Every step records what it expects (an exact line, a file hash, an owner and mode, "this copy target
does not exist yet") and refuses if the system changed after you reviewed the plan. If a step fails,
the fix's earlier steps are undone in reverse order. Applying the same plan twice is a no-op.

## Demo

`demo/run_demo.sh` builds a deliberately weak server in a temporary folder (two users, five root
services, a root crontab, a cron.d job, a writable PATH dir, docker membership, a stale process)
and runs the whole cycle: audit, plan, apply, re-audit, verify groups, roll back. Where unprivileged
user namespaces are available it runs inside a new user + mount + network namespace. Full output:
[`docs/transcript.txt`](docs/transcript.txt). Abridged:

```
$ lha audit
linux-hardening-audit on a fake root: 8 critical, 3 high, 0 medium

CRITICAL  exec-writable  [e91fca035d]
  root runs a script that a non-root user can change
  target:   /home/alice/tools/backup.py   (via backup.service)
  writable: /home/alice  (owner: alice)
  writable: /home/alice/tools  (owner: alice)
  writable: /home/alice/tools/backup.py  (owner: alice)
...
$ lha fix --out plan.json
[f8718bb1c1] run /var/spool/cron/crontabs/root:2 from a root-owned copy
    copy /home/alice/jobs -> /opt/lha/cron-root-2/jobs (root:root, no group/other write)
    crontab -u root (via stdin, exact line):
        - '  */5 * * * * cd /home/alice/jobs && ./sync.sh >> /var/log/sync.log 2>&1'
        + '  */5 * * * * cd /opt/lha/cron-root-2/jobs && ./sync.sh >> /var/log/sync.log 2>&1'
...
[0f5bebb131] run /etc/cron.d/cleanup:2 from a root-owned copy   (manual)
    note: no entry script folder to copy; make these root-owned or move them ... /home/bob/cleanup.conf

$ lha fix --plan plan.json --apply
... 8 x APPLIED
$ lha audit
linux-hardening-audit on a fake root: 1 critical, 0 high, 0 medium      # the one marked manual
$ lha verify-groups alice docker
1 process(es) of alice still have docker: 4242
$ lha rollback --all
... 8 x ROLLED BACK
$ lha audit
linux-hardening-audit on a fake root: 8 critical, 3 high, 0 medium
```

## Tests

`pytest -q`: 33 tests, no root needed. Unprivileged users cannot create files owned by other users,
so the tests (and the demo) use a **fake root**: a folder whose file modes are real and whose
ownership comes from a small table (`lha/testing.py`); `crontab`, `gpasswd` and `systemctl` are
played against that folder and every call is recorded. The audit and fix code is the same code that
runs on `/`. The tests check, among others: every planted weakness is found and nothing else;
applying the plan leaves only the manual finding; rollback restores every byte, mode, link and owner;
a failing `systemctl restart` undoes only that fix; a plan refuses when a file changed after review;
`crontab` is never given a file argument.

A demo with *real* other-user ownership needs a subordinate uid range (`newuidmap` and an
`/etc/subuid` entry) to map several users inside a namespace; that is not available on a default CI
runner, which is why the fake root exists.

## What I learned fixing this on a real server

- **Walk the whole chain, not just the script.** The script was root-owned; the folder it lived in
  was not, and neither was the module it imported. The parent directory matters as much as the file.
- **`crontab FILE` truncated a long path** (99 characters on the cron version in use) and installed
  a crontab that silently pointed nowhere. Pipe the new crontab through stdin: `crontab -u root -`.
- **Match lines byte for byte, leading whitespace included.** A "close enough" match edits the wrong
  line; zero or several matches must refuse.
- **Removing a user from a group does not take the group away from running processes.** Logging out
  is not enough while the user's `systemd --user` manager lives (lingering, another session, tmux):
  new processes it starts keep the old groups. `loginctl terminate-user` or a reboot ends it;
  `lha verify-groups` reads `/proc/*/status` to show what still has the group.
- **A relocated copy is a snapshot.** The plan says so: future deploys go to the root-owned copy,
  and a service that writes into its own folder needs a separate data directory.

## Limits

One server. It does not read sudoers rules, setuid binaries, capabilities, ACLs (`getfacl`),
kernel or package vulnerabilities, SSH keys, or containers' own contents. Python imports are found
statically (top-level `import` statements, the script's folder and `WorkingDirectory`); dynamic
imports and `PYTHONPATH` set elsewhere are not followed, except that a writable `EnvironmentFile`
is reported. Shell scripts are followed one level (`source` and absolute commands). Copying a
virtualenv works for `venv/bin/python script.py`; console scripts inside the venv keep their old
`#!` path.

## License

MIT
