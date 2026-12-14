"""Readable report of an audit."""

from .audit import summary

HINT = {
    "exec-writable": "lha fix: run a root-owned copy from /opt (the plan says when it must be manual)",
    "venv-writable": "lha fix: run a root-owned copy from /opt",
    "workdir-writable": "lha fix: run a root-owned copy from /opt",
    "definition-writable": "lha fix: make the file root-owned and not writable by others",
    "envfile-writable": "lha fix: make the file root-owned and not writable by others",
    "path-dir-writable": "lha fix: remove group/other write (or take the directory out of PATH)",
    "root-equivalent-group": "lha fix: remove the user from the group, then end their sessions",
}


def text(findings, host="this system") -> str:
    c = summary(findings)
    lines = [f"linux-hardening-audit on {host}: {c['critical']} critical, {c['high']} high, {c['medium']} medium", ""]
    if not findings:
        lines.append("No privilege-escalation paths found by the checks this tool runs (see Limits in README).")
    for f in findings:
        lines.append(f"{f.severity.upper():9} {f.kind}  [{f.id}]")
        lines.append(f"  {f.title}")
        lines.append(f"  target:   {f.path}" + (f"   (via {f.job})" if f.job else ""))
        weak = f.detail.get("weak") or [{"path": f.path, "how": f.how, "who": f.who}]
        for w in weak[:4]:
            lines.append(f"  writable: {w['path']}  ({w['how']}: {', '.join(w['who'])})")
        if len(weak) > 4:
            lines.append(f"  ... and {len(weak) - 4} more writable entries")
        lines.append(f"  fix:      {HINT[f.kind]}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
