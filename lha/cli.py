"""lha: find and safely fix privilege-escalation paths on a single Linux server.

  lha audit [--json FILE]            read-only; exit 1 if anything at or above --fail-on is found
  lha fix [--out PLAN.json]          print the fix plan; nothing is changed
  lha fix --apply [--plan PLAN.json] [--only ID ...]
  lha rollback ID | --all
  lha verify-groups USER GROUP       processes of USER that still carry GROUP
"""

import argparse
import json
import socket
import sys

from . import audit, fix, report
from .root import Root


def get_root(a):
    if a.fake_root:
        from .testing import FakeRoot, SimRunner

        r = FakeRoot(a.fake_root)
        return r, SimRunner(r)
    return Root(a.root), fix.Runner()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="lha", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default="/", help="audit a mounted system image instead of / (read-only use)")
    ap.add_argument("--fake-root", help=argparse.SUPPRESS)   # tests and the demo: ownership from a table
    sub = ap.add_subparsers(dest="cmd", required=True)
    au = sub.add_parser("audit")
    au.add_argument("--json", help="also write findings as JSON to this file ('-' for stdout)")
    au.add_argument("--fail-on", default="high", choices=list(audit.SEVERITY))
    fx = sub.add_parser("fix")
    fx.add_argument("--out", help="write the plan as JSON")
    fx.add_argument("--plan", help="apply this reviewed plan instead of making a new one")
    fx.add_argument("--apply", action="store_true", help="change the system")
    fx.add_argument("--only", nargs="+", help="fix ids to apply")
    rb = sub.add_parser("rollback")
    rb.add_argument("id", nargs="?")
    rb.add_argument("--all", action="store_true")
    vg = sub.add_parser("verify-groups")
    vg.add_argument("user")
    vg.add_argument("group")
    a = ap.parse_args(argv)
    root, runner = get_root(a)
    host = "a fake root" if a.fake_root else (socket.gethostname() if a.root == "/" else a.root)

    if a.cmd == "audit":
        found = audit.run(root)
        data = {"host": host, "summary": audit.summary(found), "findings": [f.to_dict() for f in found],
                "unreadable": sorted(root.unreadable)}
        if a.json == "-":
            print(json.dumps(data, indent=1))
        else:
            print(report.text(found, host), end="")
            if root.unreadable:
                print(f"\n{len(root.unreadable)} path(s) could not be read; run as root for a complete audit: "
                      + ", ".join(sorted(root.unreadable)[:5]))
            if a.json:
                with open(a.json, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=1)
        return 1 if any(audit.SEVERITY[f.severity] >= audit.SEVERITY[a.fail_on] for f in found) else 0

    if a.cmd == "fix":
        if a.plan:
            with open(a.plan, encoding="utf-8") as f:
                p = json.load(f)
        else:
            p = fix.plan(root, audit.run(root))
        if a.out:
            with open(a.out, "w", encoding="utf-8") as f:
                json.dump(p, f, indent=1)
        print(fix.plan_text(p), end="")
        if not a.apply:
            print("plan only: nothing was changed (add --apply to apply it)")
            return 0
        return 1 if fix.apply(root, runner, p, set(a.only or [])) else 0

    if a.cmd == "rollback":
        ids = fix.applied(root) if a.all else [a.id]
        if not ids or ids == [None]:
            print("nothing to roll back")
            return 0
        for i in ids:
            fix.rollback(root, runner, i)
        return 0

    if a.cmd == "verify-groups":
        pids = fix.processes_with_group(root, a.user, a.group)
        if pids:
            print(f"{len(pids)} process(es) of {a.user} still have {a.group}: {' '.join(map(str, pids))}")
            print(f"end them with: loginctl terminate-user {a.user}   (or reboot)")
            return 1
        print(f"no process of {a.user} has {a.group}")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
