#!/usr/bin/env bash
# The whole cycle on a deliberately weak fake server: audit, plan, apply, re-audit, verify groups, rollback.
# Nothing outside a temporary folder is touched. Where unprivileged user namespaces work, the demo also
# runs without network access in a new user + mount + network namespace.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "${LHA_DEMO_INNER:-}" != 1 ]] && unshare --user --map-root-user --net --mount true 2>/dev/null; then
    exec env LHA_DEMO_INNER=1 unshare --user --map-root-user --net --mount bash "$0"
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python3 -c "import sys; sys.path.insert(0, '.'); from lha import scenario; scenario.make('$work/server')"
lha() { python3 -m lha --fake-root "$work/server" "$@"; }
step() { printf '\n$ lha %s\n' "$*"; }

step audit;                      lha audit || true
step fix --out plan.json;        lha fix --out "$work/plan.json"
step fix --plan plan.json --apply; lha fix --plan "$work/plan.json" --apply | grep -E 'APPLIED|FAILED|undone|note: logging'
step audit;                      lha audit || true
step verify-groups alice docker; lha verify-groups alice docker || true
step rollback --all;             lha rollback --all
step audit;                      { lha audit || true; } | head -n 1
