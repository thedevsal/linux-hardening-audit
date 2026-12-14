from lha.testing import build
from lha.writable import chain, writers

ACCOUNTS = {"/etc/passwd": "root:x:0:0::/root:/bin/sh\nann:x:1000:1000::/home/ann:/bin/sh\n",
            "/etc/group": "root:x:0:\nann:x:1000:\nops:x:60:ann\nempty:x:61:\n"}


def make(tmp_path, files, owners=None):
    return build(str(tmp_path), {**ACCOUNTS, **files}, owners)


def test_owner_group_world(tmp_path):
    r = make(tmp_path, {"/a": "", "/b": ("", 0o664), "/c": ("", 0o646), "/d": ("", 0o664), "/e": ("", 0o644)},
             {"/a": (1000, 1000), "/b": (0, 60), "/d": (0, 61)})
    assert writers(r, "/a") == (("ann",), "owner")
    assert writers(r, "/b") == (("ann",), "group")
    assert writers(r, "/c") == (("everyone",), "world")
    assert writers(r, "/d") is None          # group-writable, but nobody non-root is in it
    assert writers(r, "/e") is None


def test_primary_group_counts(tmp_path):
    r = make(tmp_path, {"/f": ("", 0o664)}, {"/f": (0, 1000)})
    assert writers(r, "/f") == (("ann",), "group")


def test_sticky_world_writable_dir_does_not_expose_roots_files(tmp_path):
    r = make(tmp_path, {"/tmp/": ("", 0o1777), "/tmp/job.sh": ("", 0o755)})
    assert chain(r, "/tmp/job.sh") == []


def test_parent_directory_is_part_of_the_chain(tmp_path):
    r = make(tmp_path, {"/srv/app/": "", "/srv/app/run.sh": ("", 0o755)}, {"/srv/app/": (1000, 1000)})
    assert [w.path for w in chain(r, "/srv/app/run.sh")] == ["/srv/app"]


def test_symlink_target_chain_is_followed(tmp_path):
    r = make(tmp_path, {"/home/ann/": "", "/home/ann/tool": ("", 0o755),
                        "/usr/local/bin/tool": ("->", "/home/ann/tool")}, {"/home/ann/": (1000, 1000)})
    assert [w.path for w in chain(r, "/usr/local/bin/tool")] == ["/home/ann"]


def test_absolute_links_stay_inside_the_fake_root(tmp_path):
    r = make(tmp_path, {"/usr/bin/": "", "/bin": ("->", "/usr/bin")})
    assert not r.exists("/bin/sh")           # the host has /usr/bin/sh; the fake root does not
    assert r.real("/bin/x") == str(tmp_path) + "/usr/bin/x"
