import json

import pytest
from conftest import snapshot

from lha import audit, fix
from lha.testing import FakeRoot, SimRunner


def make_plan(root):
    return fix.plan(root, audit.run(root))


def test_plan_changes_nothing(server, tmp_path):
    root, runner = server
    before = snapshot(tmp_path / "root")
    p = make_plan(root)
    assert snapshot(tmp_path / "root") == before and runner.calls == []
    titles = [f["title"] for f in p["fixes"]]
    assert "run backup.service from a root-owned copy" in titles and "remove alice from docker" in titles
    manual = [f for f in p["fixes"] if f["manual"]]
    assert len(manual) == 1 and "/home/bob/cleanup.conf" in manual[0]["manual"][0]


def test_apply_closes_every_automatic_finding(server):
    root, runner = server
    assert fix.apply(root, runner, make_plan(root), log=lambda *a: None) == 0
    left = {(f.kind, f.path) for f in audit.run(FakeRoot(root.base))}
    assert left == {("exec-writable", "/home/bob/cleanup.conf")}    # the one the plan marked manual


def test_systemd_dropin_and_root_owned_copy(server):
    root, runner = server
    fix.apply(root, runner, make_plan(root), log=lambda *a: None)
    d = root.read_text("/etc/systemd/system/backup.service.d/90-linux-hardening-audit.conf")
    assert "ExecStart=\nExecStart=/usr/bin/python3 /opt/lha/backup.service/tools/backup.py --all\n" in d
    assert root.read_text("/opt/lha/backup.service/tools/helpers.py") == "def run():\n    return 0\n"
    info = root.info("/opt/lha/backup.service/tools/backup.py")
    assert (info.uid, info.gid, info.mode & 0o022) == (0, 0, 0)
    assert ["systemctl", "daemon-reload"] in [c for c, _ in runner.calls]


def test_crontab_goes_through_stdin_and_keeps_bytes(server):
    root, runner = server
    fix.apply(root, runner, make_plan(root), log=lambda *a: None)
    writes = [(argv, data) for argv, data in runner.calls if argv[0] == "crontab" and "-l" not in argv]
    assert writes and all(argv == ["crontab", "-u", "root", "-"] for argv, _ in writes)
    lines = root.read_text("/var/spool/cron/crontabs/root").split("\n")
    assert lines[1] == "  */5 * * * * cd /opt/lha/cron-root-2/jobs && ./sync.sh >> /var/log/sync.log 2>&1"
    assert lines[2] == "30 2 * * * /opt/lha/cron-root-3/archive/export_and_compress_reports.sh"
    assert lines[3] == "0 4 * * * /usr/local/bin/safe-tool" and lines[0].startswith("# m h")


def test_line_match_is_byte_exact():
    data = b"# x\n  */5 * * * * job\n"
    assert fix._replace_line(data, "  */5 * * * * job", "  */5 * * * * new") == b"# x\n  */5 * * * * new\n"
    with pytest.raises(fix.Refused):
        fix._replace_line(data, "*/5 * * * * job", "x")             # leading whitespace differs
    with pytest.raises(fix.Refused):
        fix._replace_line(b"a\na\n", "a", "b")                      # not unique


def test_rollback_restores_everything(server, tmp_path):
    root, runner = server
    before = snapshot(tmp_path / "root")
    fix.apply(root, runner, make_plan(root), log=lambda *a: None)
    assert snapshot(tmp_path / "root") != before
    for i in fix.applied(root):
        fix.rollback(FakeRoot(root.base), runner, i, log=lambda *a: None)
    assert snapshot(tmp_path / "root") == before
    assert fix.applied(root) == []


def test_failed_step_undoes_its_fix_only(server, tmp_path):
    root, _ = server
    runner = SimRunner(root, fail={"systemctl restart backup.service"})
    p = make_plan(root)
    failed = fix.apply(root, runner, p, log=lambda *a: None)
    assert failed == 1
    assert not root.exists("/opt/lha/backup.service")
    assert not root.exists("/etc/systemd/system/backup.service.d")
    assert len(fix.applied(root)) == len([f for f in p["fixes"] if f["steps"]]) - 1


def test_refuses_when_the_system_changed_after_review(server, tmp_path):
    root, runner = server
    p = json.loads(json.dumps(make_plan(root)))
    (tmp_path / "root/etc/default/app").chmod(0o600)               # owner/mode no longer what was reviewed
    logs = []
    fix.apply(root, runner, p, log=logs.append)
    assert any("FAILED: /etc/default/app owner/mode changed" in m for m in logs)


def test_edit_line_refuses_a_changed_file(server, tmp_path):
    root, runner = server
    step = {"op": "edit-line", "path": "/etc/cron.d/cleanup", "old": "0 3 * * * root /usr/local/sbin/cleanup.sh",
            "new": "x", "sha256": fix.sha(root.read_bytes("/etc/cron.d/cleanup"))}
    with open(root.real("/etc/cron.d/cleanup"), "a") as f:
        f.write("# edited by hand\n")
    with pytest.raises(fix.Refused, match="changed since the plan"):
        fix.do_step(root, runner, step, tmp_path)


def test_apply_twice_is_a_no_op(server):
    root, runner = server
    p = make_plan(root)
    fix.apply(root, runner, p, log=lambda *a: None)
    logs = []
    assert fix.apply(root, runner, p, log=logs.append) == 0
    assert all("already applied" in m for m in logs)


def test_group_removal_and_stale_sessions(server):
    root, runner = server
    p = make_plan(root)
    gid = [f for f in p["fixes"] if f["title"] == "remove alice from docker"]
    fix.apply(root, runner, {"fixes": gid}, log=lambda *a: None)
    assert "alice" not in FakeRoot(root.base).groups()["docker"][1]
    assert fix.processes_with_group(root, "alice", "docker") == [4242]   # still carries it until the session ends
    assert any("loginctl terminate-user alice" in n for n in gid[0]["notes"])
