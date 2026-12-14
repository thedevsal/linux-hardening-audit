from lha import audit, scenario
from lha.testing import build


def kinds(findings):
    return {(f.kind, f.path, f.job) for f in findings}


def test_every_planted_weakness_is_found(server):
    root, _ = server
    got = kinds(audit.run(root))
    spool = "/var/spool/cron/crontabs/root"
    assert got == {
        ("definition-writable", "/etc/systemd/system/legacy.service", "legacy.service"),
        ("envfile-writable", "/etc/default/app", "app.service"),
        ("exec-writable", "/home/alice/tools/backup.py", "backup.service"),
        ("exec-writable", "/home/alice/tools/helpers.py", "backup.service"),
        ("venv-writable", "/opt/metrics/venv", "metrics.service"),
        ("exec-writable", "/home/alice/jobs/sync.sh", f"{spool}:2"),
        ("workdir-writable", "/home/alice/jobs", f"{spool}:2"),
        ("exec-writable", scenario.LONG, f"{spool}:3"),
        ("exec-writable", "/home/bob/cleanup.conf", "/etc/cron.d/cleanup:2"),
        ("path-dir-writable", "/opt/tools/bin", None),
        ("root-equivalent-group", "group:docker", None),
    }


def test_non_root_and_clean_jobs_are_not_reported(server):
    jobs = {f.job for f in audit.run(server[0])}
    assert "web.service" not in jobs and "safe.service" not in jobs
    assert "/etc/cron.d/cleanup:3" not in jobs and "/var/spool/cron/crontabs/root:4" not in jobs


def test_chain_lists_each_weak_link(server):
    f = next(f for f in audit.run(server[0]) if f.path == "/home/alice/tools/backup.py")
    assert [w["path"] for w in f.detail["weak"]] == ["/home/alice", "/home/alice/tools", "/home/alice/tools/backup.py"]
    assert f.severity == "critical" and f.who == ["alice"]


def test_clean_system_has_no_findings(tmp_path):
    root = build(str(tmp_path), {
        "/etc/passwd": "root:x:0:0::/root:/bin/sh\nann:x:1000:1000::/home/ann:/bin/sh\n",
        "/etc/group": "root:x:0:\nann:x:1000:\ndocker:x:999:\n",
        "/usr/bin/python3": ("", 0o755), "/opt/app/run.py": "import json\n",
        "/etc/systemd/system/app.service": "[Service]\nExecStart=/usr/bin/python3 /opt/app/run.py\n",
        "/etc/crontab": "0 1 * * * root /usr/bin/python3 /opt/app/run.py\n"})
    assert audit.run(root) == []


def test_unreadable_paths_are_reported_not_fatal(server, tmp_path):
    root, _ = server
    spool = tmp_path / "root/var/spool/cron/crontabs"
    spool.chmod(0)
    try:
        found = audit.run(root)
    finally:
        spool.chmod(0o755)
    assert "/var/spool/cron/crontabs" in root.unreadable
    assert not any(f.job and f.job.startswith("/var/spool") for f in found)
