"""From a command line to every file it makes root execute or load.

The chain of a command: the program (found through PATH if it is a bare name), the interpreter named
on a script's #! line, the script given to an interpreter, a Python script's local imports (followed
recursively), the virtualenv an interpreter lives in, and files a shell script sources.
"""

import ast
import posixpath
import re
import shlex
from dataclasses import dataclass

INTERPRETER = re.compile(r"^(python[0-9.]*|bash|sh|dash|zsh|ksh|perl|ruby|node|php[0-9.]*)$")
SHELLS = {"bash", "sh", "dash", "zsh", "ksh"}
WRAPPERS = {"exec", "nice", "ionice", "timeout", "nohup", "env", "flock", "chrt", "taskset", "stdbuf"}
CONTROL = {";", "&&", "||", "|", "&", "(", ")", "{", "}"}
MAX_FILES = 200


@dataclass(frozen=True)
class Step:
    path: str
    role: str        # program | interpreter | script | module | venv | sourced | path-dir | workdir


def split_commands(line: str) -> list[list[str]]:
    """Simple commands of a shell line, without redirections and leading VAR=value assignments."""
    lex = shlex.shlex(line, posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        tokens = list(lex)
    except ValueError:
        tokens = line.split()
    cmds, cur, skip = [], [], False
    for t in tokens:
        if skip:
            skip = False
            continue
        if t in CONTROL:
            cmds, cur = (cmds + [cur]) if cur else cmds, []
            continue
        if set(t) <= set("<>&") and any(c in t for c in "<>"):
            if cur and cur[-1].isdigit():
                cur.pop()                 # the "2" of "2>&1"
            skip = True                   # the target: a file, or the fd after ">&"
            continue
        if not cur and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
            continue
        cur.append(t)
    return cmds + ([cur] if cur else [])


def which(root, name, path_var):
    for d in path_var.split(":"):
        cand = posixpath.join(d or ".", name)
        if d.startswith("/") and root.is_file(cand):
            return cand, path_var.split(":")[: path_var.split(":").index(d) + 1]
    return None, path_var.split(":")


def shebang(root, path):
    try:
        head = root.read_bytes(path)[:256].split(b"\n", 1)[0]
    except OSError:
        return []
    if not head.startswith(b"#!"):
        return []
    parts = head[2:].decode("utf-8", "replace").split()
    if parts and posixpath.basename(parts[0]) == "env":
        parts = [p for p in parts[1:] if not p.startswith("-")]
    return parts


def venv_of(root, interpreter):
    """The virtualenv directory if this interpreter lives in one (bin/python next to ../pyvenv.cfg)."""
    top = posixpath.dirname(posixpath.dirname(interpreter))
    return top if root.is_file(posixpath.join(top, "pyvenv.cfg")) else None


def python_imports(root, script, search_dirs, out, budget):
    try:
        tree = ast.parse(root.read_text(script))
    except (SyntaxError, ValueError, OSError):
        return
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module.split(".")[0])
    for name in sorted(names):
        for d in search_dirs:
            for cand in (posixpath.join(d, name + ".py"), posixpath.join(d, name, "__init__.py")):
                if root.is_file(cand) and Step(cand, "module") not in out and len(out) < budget:
                    out.append(Step(cand, "module"))
                    if cand.endswith("__init__.py"):
                        pkg = posixpath.dirname(cand)
                        for f in root.listdir(pkg):
                            if f.endswith(".py") and len(out) < budget:
                                out.append(Step(posixpath.join(pkg, f), "module"))
                    python_imports(root, cand, [posixpath.dirname(cand)] + search_dirs, out, budget)


def shell_sources(root, script, out):
    try:
        text = root.read_text(script)
    except OSError:
        return
    for line in text.splitlines():
        for cmd in split_commands(line.split("#", 1)[0]):
            if cmd[0] in ("source", ".") and len(cmd) > 1 and cmd[1].startswith("/") and root.is_file(cmd[1]):
                out.append(Step(cmd[1], "sourced"))
            elif cmd[0].startswith("/") and root.is_file(cmd[0]):
                out.append(Step(cmd[0], "program"))


def chain(root, line: str, path_var: str, workdir: str | None = None) -> list[Step]:
    out: list[Step] = []
    if workdir:
        out.append(Step(workdir, "workdir"))
    for argv in split_commands(line.lstrip("@-:+!")):
        if argv[0] == "cd" and len(argv) > 1:   # later commands on the line run there
            workdir = argv[1] if argv[1].startswith("/") else posixpath.join(workdir or "/", argv[1])
        _command(root, argv, path_var, workdir, out, 0)
    return list(dict.fromkeys(out))


def _command(root, argv, path_var, workdir, out, depth):
    if not argv or depth > 3:
        return
    prog = argv[0]
    if prog in ("cd", "source", "."):
        if prog == "cd" and len(argv) > 1 and argv[1].startswith("/"):
            out.append(Step(argv[1], "workdir"))
        elif len(argv) > 1 and argv[1].startswith("/"):
            out.append(Step(argv[1], "sourced"))
        return
    if prog in WRAPPERS:   # runs its argument as the same user: look through it
        rest = list(argv[1:])
        while rest and (rest[0].startswith("-") or "=" in rest[0] or re.fullmatch(r"[\d.]+[smhd]?", rest[0])):
            rest.pop(0)
        if prog == "flock" and rest:
            rest.pop(0)   # the lock file
        return _command(root, rest, path_var, workdir, out, depth + 1)
    if prog.startswith("/"):
        path = prog
    elif "/" in prog:
        path = posixpath.normpath(posixpath.join(workdir or "/", prog))
    else:
        path, dirs = which(root, prog, path_var)
        out += [Step(d, "path-dir") for d in dirs if d.startswith("/")]
        if not path:
            return
    out.append(Step(path, "program"))
    base = posixpath.basename(path)
    if INTERPRETER.match(base):
        _interpreter(root, path, base, argv[1:], workdir, out)
        return
    sb = shebang(root, path)
    if sb:
        interp = sb[0] if sb[0].startswith("/") else (which(root, sb[0], path_var)[0] or sb[0])
        out.append(Step(interp, "interpreter"))
        _interpreter(root, interp, posixpath.basename(interp), sb[1:] + [path] + argv[1:], workdir, out,
                     script_known=path)


def _interpreter(root, interp, base, args, workdir, out, script_known=None):
    venv = venv_of(root, interp)
    if venv:
        out.append(Step(venv, "venv"))
    script, module = script_known, None
    it = iter(args)
    for a in it:
        if a in ("-c", "-e"):
            return
        if a == "-m":
            module = next(it, None)
            break
        if not a.startswith("-"):
            script = script or a
            break
    if script and not script.startswith("/") and workdir:
        script = posixpath.join(workdir, script)
    if script and root.is_file(script):
        if Step(script, "program") not in out:
            out.append(Step(script, "script"))
        if base.startswith("python"):
            python_imports(root, script, [posixpath.dirname(script)], out, MAX_FILES)
        elif base in SHELLS:
            shell_sources(root, script, out)
    elif module and workdir:
        for cand in (posixpath.join(workdir, module.replace(".", "/") + ".py"),
                     posixpath.join(workdir, module.split(".")[0], "__init__.py")):
            if root.is_file(cand):
                out.append(Step(cand, "module"))
                python_imports(root, cand, [workdir], out, MAX_FILES)
