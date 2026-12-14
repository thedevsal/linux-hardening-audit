import json

from lha.cli import main


def test_audit_exit_codes_and_json(server, tmp_path, capsys):
    root, _ = server
    out = tmp_path / "f.json"
    assert main(["--fake-root", root.base, "audit", "--json", str(out)]) == 1
    data = json.loads(out.read_text())
    assert data["summary"] == {"critical": 8, "high": 3, "medium": 0, "info": 0}
    assert all({"id", "severity", "kind", "path", "who"} <= set(f) for f in data["findings"])
    assert "CRITICAL" in capsys.readouterr().out


def test_fix_without_apply_changes_nothing(server, tmp_path, capsys):
    root, _ = server
    assert main(["--fake-root", root.base, "fix", "--out", str(tmp_path / "p.json")]) == 0
    assert "nothing was changed" in capsys.readouterr().out
    assert not root.exists("/opt/lha")


def test_reviewed_plan_apply_then_rollback(server, tmp_path, capsys):
    root, _ = server
    plan = tmp_path / "p.json"
    main(["--fake-root", root.base, "fix", "--out", str(plan)])
    assert main(["--fake-root", root.base, "fix", "--plan", str(plan), "--apply"]) == 0
    assert main(["--fake-root", root.base, "audit", "--fail-on", "critical"]) == 1   # the manual one is left
    assert main(["--fake-root", root.base, "verify-groups", "alice", "docker"]) == 1
    assert main(["--fake-root", root.base, "rollback", "--all"]) == 0
    assert not root.exists("/opt/lha")
