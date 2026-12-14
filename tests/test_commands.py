from lha.commands import chain, split_commands
from lha.testing import build


def test_split_shell_line():
    line = "cd /srv && FOO=1 ./run.sh --x >> /var/log/x.log 2>&1; /usr/bin/true | tee -a /tmp/o"
    assert split_commands(line) == [["cd", "/srv"], ["./run.sh", "--x"], ["/usr/bin/true"], ["tee", "-a", "/tmp/o"]]


def roles(steps):
    return [(s.role, s.path) for s in steps]


def test_interpreter_script_and_local_imports(tmp_path):
    r = build(str(tmp_path), {
        "/usr/bin/python3": "", "/app/main.py": "import os\nfrom lib import x\nimport pkg.sub\n",
        "/app/lib.py": "import deep\n", "/app/deep.py": "", "/app/pkg/__init__.py": "", "/app/pkg/sub.py": ""})
    got = roles(chain(r, "nice -n 10 timeout 5m python3 -u /app/main.py --flag", "/usr/bin"))
    assert ("program", "/usr/bin/python3") in got and ("script", "/app/main.py") in got
    modules = ["/app/lib.py", "/app/deep.py", "/app/pkg/__init__.py", "/app/pkg/sub.py"]
    assert {("module", p) for p in modules} <= set(got)
    assert ("path-dir", "/usr/bin") in got


def test_shebang_env_and_venv(tmp_path):
    r = build(str(tmp_path), {
        "/v/pyvenv.cfg": "", "/v/bin/python": "",
        "/usr/local/bin/tool": ("#!/usr/bin/env -S /v/bin/python -u\n", 0o755)})
    got = roles(chain(r, "/usr/local/bin/tool", "/usr/bin"))
    assert got[:3] == [("program", "/usr/local/bin/tool"), ("interpreter", "/v/bin/python"), ("venv", "/v")]


def test_relative_program_after_cd_and_sourced_files(tmp_path):
    r = build(str(tmp_path), {"/usr/bin/bash": "", "/etc/j.conf": "", "/usr/bin/x": "",
                              "/j/run.sh": ("#!/usr/bin/bash\nsource /etc/j.conf\n/usr/bin/x\n", 0o755)})
    got = roles(chain(r, "cd /j && ./run.sh", "/usr/bin"))
    assert ("workdir", "/j") in got and ("program", "/j/run.sh") in got
    assert ("sourced", "/etc/j.conf") in got and ("program", "/usr/bin/x") in got


def test_python_dash_m_uses_working_directory(tmp_path):
    r = build(str(tmp_path), {"/usr/bin/python3": "", "/w/svc/__init__.py": "", "/w/svc/main.py": "import helper\n",
                              "/w/helper.py": ""})
    got = roles(chain(r, "/usr/bin/python3 -m svc.main", "/usr/bin", workdir="/w"))
    assert ("module", "/w/svc/main.py") in got and ("module", "/w/helper.py") in got
