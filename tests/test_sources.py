from lha.sources import cron_jobs, root_paths, systemd_jobs
from lha.testing import build


def test_systemd_root_only_and_dropin_reset(tmp_path):
    r = build(str(tmp_path), {
        "/etc/systemd/system/a.service": "[Service]\nExecStart=/old\nExecStartPre=/pre\nWorkingDirectory=/w\n",
        "/etc/systemd/system/a.service.d/override.conf": "[Service]\nExecStart=\nExecStart=/new --x\n",
        "/etc/systemd/system/b.service": "[Service]\nUser=nobody\nExecStart=/b\n",
        "/etc/systemd/system/c.service": "[Service]\nDynamicUser=yes\nExecStart=/c\n",
        "/lib/systemd/system/a.service": "[Service]\nExecStart=/shadowed\n",
        "/etc/systemd/system/t@.service": "[Service]\nExecStart=/template %i\n",
    })
    jobs = {j.name: j for j in systemd_jobs(r)}
    assert set(jobs) == {"a.service"}
    a = jobs["a.service"]
    assert a.commands == ["/pre", "/new --x"] and a.workdir == "/w"
    assert a.execs == {"ExecStartPre": ["/pre"], "ExecStart": ["/new --x"]}
    assert a.extra_files == ["/etc/systemd/system/a.service.d/override.conf"]


def test_cron_files_users_and_exact_lines(tmp_path):
    r = build(str(tmp_path), {
        "/etc/crontab": "PATH=/usr/sbin:/usr/bin\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n"
                        "@reboot   root /usr/local/bin/boot.sh\n0 1 * * * alice /home/alice/x.sh\n",
        "/var/spool/cron/crontabs/root": "\t*/10 * * * * /usr/local/bin/tick % ignored stdin\n",
        "/etc/cron.daily/logrotate": ("#!/bin/sh\n", 0o755),
        "/etc/cron.daily/README": ("not run\n", 0o644),
        "/etc/cron.daily/skip.sh": ("#!/bin/sh\n", 0o755),   # run-parts ignores names with dots
    })
    jobs = cron_jobs(r)
    lines = {j.name: j for j in jobs}
    assert "/etc/crontab:4" not in lines                 # alice's job is not root's
    assert lines["/etc/crontab:3"].commands == ["/usr/local/bin/boot.sh"]
    assert lines["/etc/crontab:2"].path == "/usr/sbin:/usr/bin"
    spool = lines["/var/spool/cron/crontabs/root:1"]
    assert spool.line == "\t*/10 * * * * /usr/local/bin/tick % ignored stdin"
    assert spool.commands == ["/usr/local/bin/tick "]
    assert [j.name for j in jobs if j.kind == "run-parts"] == ["/etc/cron.daily/logrotate"]


def test_root_paths(tmp_path):
    r = build(str(tmp_path), {"/etc/environment": 'PATH="/opt/x/bin:/usr/bin"\n'})
    assert root_paths(r)["/opt/x/bin:/usr/bin"] == "/etc/environment"
