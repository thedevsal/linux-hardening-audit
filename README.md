# linux-hardening-audit

[![ci](https://github.com/thedevsal/linux-hardening-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/thedevsal/linux-hardening-audit/actions/workflows/ci.yml)

A command-line audit, `lha`, that finds and safely fixes the ways a normal user can become root
on a single Linux server, for administrators of small servers.

## Why it matters

The usual way in is not an exploit. It is something root runs that a user can still edit: a
backup script in a home folder, a group-writable virtualenv, an `EnvironmentFile` owned by the
app user, or a user in the `docker` group. `lha` walks the whole execution chain of every root job.

## Quick start

Linux, Python 3.11+, no dependencies. The audit is read-only and works as any user; run it as
root to see everything (unreadable paths are listed, never skipped silently).

```bash
pip install -e ".[dev]"
lha audit                                   # exit 1 if anything high or critical is found
lha fix --out plan.json                     # the fix plan; nothing is changed
sudo lha fix --plan plan.json --apply       # apply exactly the reviewed plan
sudo lha rollback --all                     # or: lha rollback <id>
lha verify-groups alice docker              # processes that still carry a removed group
bash demo/run_demo.sh                       # the whole cycle on a deliberately weak fake server
```

`--root /mnt/image` audits a mounted system image.

## How it works

1. **Collect root jobs**: systemd units and drop-ins, `/etc/crontab`, `cron.d`, root's crontab,
   `cron.daily` and the like, plus root's `PATH` directories and group memberships.
2. **Walk each chain**: the program found via `PATH`, the `#!` interpreter, the script, its
   Python imports and venv, sourced files, `WorkingDirectory`, `EnvironmentFile`, the unit file.
3. **Check every link**, each parent directory and symlink target: owned by a non-root user,
   group-writable with a non-root member, or world-writable.
4. **Write a fix plan** you review. Nothing changes until you apply it.
5. **Apply** checks before each step that the system still matches what was reviewed (an exact
   line, a file hash, an owner and mode). If a step fails, that fix is undone, newest step first.
6. **Roll back** any fix by id from the recorded owners, modes, lines and backups.

| finding | severity | example | fix |
|---|---|---|---|
| `exec-writable` | critical | a root service runs `~alice/tools/backup.py` | root-owned copy in `/opt/lha/`, drop-in points at it |
| `venv-writable` | critical | root runs a venv whose `site-packages` is group-writable | same copy, venv included |
| `envfile-writable` | critical | `EnvironmentFile` owned by the app user (`LD_PRELOAD=` is one line away) | `chown root:root`, no group/other write |
| `definition-writable` | critical | a unit, drop-in or cron file a group member can edit | `chown root:root`, no group/other write |
| `workdir-writable` | high | `cd ~alice/jobs && ./sync.sh` in root's crontab | root-owned copy, cron line rewritten |
| `path-dir-writable` | high | `/opt/tools/bin` (mode 777) in root's `PATH` | `chown root:root`, no group/other write |
| `root-equivalent-group` | high | alice in `docker`, `lxd`, `lxc`, `libvirt` or `disk` | `gpasswd -d` |

Anything it cannot fix safely is marked **manual** in the plan, with the reason.

## Results

`bash demo/run_demo.sh` builds a weak server in a temporary folder (two users, five root
services, a root crontab, a cron.d job, a writable `PATH` dir, docker membership, a stale
process) and runs the full cycle. Full output: [`docs/transcript.txt`](docs/transcript.txt).

| step | result |
|---|---|
| audit | 8 critical, 3 high, 0 medium |
| fix plan | 9 fixes, 1 of them marked manual |
| apply | 8 fixes applied |
| audit again | 1 critical (the manual one), 0 high |
| verify-groups alice docker | 1 process still has the group |
| roll back all | 8 rolled back; audit back to 8 critical, 3 high |

Tests: 33 pass, no root needed. They use a fake root: real file modes, ownership from a table,
and `crontab`, `gpasswd` and `systemctl` played against it. The audit and fix code is the code
that runs on `/`. Among the checks: rollback restores every byte, mode, link and owner; a plan
refuses when a file changed after review; `crontab` is never given a file argument.

## What I learned

- Walk the whole chain. The script was root-owned; the folder it lived in was not, and neither
  was the module it imported.
- `crontab FILE` truncated a long path (99 characters on the cron version in use) and installed
  a crontab that pointed nowhere. Pipe it through stdin: `crontab -u root -`.
- Match lines byte for byte, leading whitespace included. Zero or several matches must refuse.
- Removing a user from a group does not remove it from running processes while their
  `systemd --user` manager lives. `lha verify-groups` reads `/proc/*/status` to show what still has it.

## Limits

One server. It does not read sudoers, setuid binaries, capabilities, ACLs, kernel or package
vulnerabilities, SSH keys or container contents. Python imports are found statically; dynamic
imports and `PYTHONPATH` set elsewhere are not followed. Shell scripts are followed one level.
A relocated copy is a snapshot: future deploys must go to the root-owned copy.

## License

MIT
