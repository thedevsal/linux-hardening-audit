import pytest

from lha import scenario
from lha.testing import FakeRoot, SimRunner


@pytest.fixture
def server(tmp_path):
    """The weak demo server as a fake root (no real root needed)."""
    scenario.make(tmp_path / "root")
    root = FakeRoot(str(tmp_path / "root"))
    return root, SimRunner(root)


def snapshot(base):
    """Every file's bytes and mode, every link's target, plus the ownership table."""
    out = {}
    for p in sorted(base.rglob("*")):
        rel = str(p.relative_to(base))
        if rel == "var/lib" or rel.startswith("var/lib/linux-hardening-audit"):
            continue   # the tool's own records and backups are kept on purpose
        if p.is_symlink():
            out[rel] = ("link", str(p.readlink()))
        elif p.is_dir():
            out[rel] = ("dir", p.stat().st_mode)
        else:
            out[rel] = (p.read_bytes(), p.stat().st_mode)
    return out
