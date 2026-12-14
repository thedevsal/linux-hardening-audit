"""A small, deliberately weak server used by the tests and the demo (`python -m demo`)."""

from .testing import build

LONG = "/home/alice/projects/customer-reports/nightly-export/scripts/2026/archive/export_and_compress_reports.sh"

FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"
                   "bob:x:1001:1001::/home/bob:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n",
    "/etc/group": "root:x:0:\nadm:x:4:alice\ndisk:x:6:\nwww-data:x:33:\nstaff:x:50:bob\ndocker:x:999:alice\n"
                  "alice:x:1000:\nbob:x:1001:\n",
    "/etc/environment": 'PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/tools/bin"\n',
    "/usr/bin/python3": ("#!fake interpreter\n", 0o755),
    "/usr/bin/bash": ("#!fake shell\n", 0o755),
    "/bin": ("->", "/usr/bin"),
    "/usr/local/bin/safe-tool": ("#!/bin/bash\necho ok\n", 0o755),
    "/usr/local/bin/app-runner": ("#!/bin/bash\nexec /usr/local/bin/safe-tool\n", 0o755),
    "/opt/tools/bin/": ("", 0o777),
    # 1. root service running a script in a user's home, which imports a sibling module
    "/home/alice/": ("", 0o750),
    "/home/alice/tools/backup.py": "import os\nimport helpers\n\nhelpers.run()\n",
    "/home/alice/tools/helpers.py": "def run():\n    return 0\n",
    "/etc/systemd/system/backup.service": "[Unit]\nDescription=Nightly backup\n\n[Service]\nType=oneshot\n"
                                          "ExecStart=/usr/bin/python3 /home/alice/tools/backup.py --all\n",
    # 2. root service whose virtualenv is group-writable by staff (bob)
    "/opt/metrics/venv/pyvenv.cfg": "home = /usr/bin\n",
    "/opt/metrics/venv/bin/python": ("->", "/usr/bin/python3"),
    "/opt/metrics/venv/lib/python3.12/site-packages/": ("", 0o775),
    "/opt/metrics/venv/lib/python3.12/site-packages/requests/__init__.py": "",
    "/opt/metrics/metrics/__init__.py": "",
    "/opt/metrics/metrics/main.py": "import json\n",
    "/etc/systemd/system/metrics.service": "[Service]\nWorkingDirectory=/opt/metrics\n"
                                           "ExecStart=/opt/metrics/venv/bin/python -m metrics.main\n",
    # 3. not root: must not be reported
    "/etc/systemd/system/web.service": "[Service]\nUser=www-data\nExecStart=/home/alice/tools/backup.py\n",
    # 4. clean root service
    "/etc/systemd/system/safe.service": "[Service]\nExecStart=/usr/local/bin/safe-tool\n",
    # 5. EnvironmentFile owned by bob
    "/etc/default/app": "MODE=fast\n",
    "/etc/systemd/system/app.service": "[Service]\nEnvironmentFile=-/etc/default/app\n"
                                       "ExecStart=/usr/local/bin/app-runner\n",
    # 6. unit file group-writable by staff; a drop-in replaces its ExecStart
    "/etc/systemd/system/legacy.service": ("[Service]\nExecStart=/usr/local/bin/app-runner --old\n", 0o664),
    "/etc/systemd/system/legacy.service.d/10-new.conf": "[Service]\nExecStart=\nExecStart=/usr/local/bin/safe-tool\n",
    # 7. root crontab: leading whitespace, cd + relative script, and a path longer than 99 characters
    "/home/alice/jobs/sync.sh": ("#!/bin/bash\nrsync -a /srv/data /backup/\n", 0o755),
    LONG: ("#!/bin/bash\ntar czf /backup/reports.tgz /srv/reports\n", 0o755),
    "/var/spool/cron/crontabs/root": "# m h dom mon dow command\n"
                                     "  */5 * * * * cd /home/alice/jobs && ./sync.sh >> /var/log/sync.log 2>&1\n"
                                     f"30 2 * * * {LONG}\n"
                                     "0 4 * * * /usr/local/bin/safe-tool\n",
    # 8. root-owned cron.d script that sources a file bob owns
    "/usr/local/sbin/cleanup.sh": ("#!/bin/bash\n. /home/bob/cleanup.conf\nfind /tmp -mtime +7 -delete\n", 0o755),
    "/home/bob/cleanup.conf": "DAYS=7\n",
    "/etc/cron.d/cleanup": "SHELL=/bin/bash\n0 3 * * * root /usr/local/sbin/cleanup.sh\n"
                           "15 3 * * * bob /home/bob/x.sh\n",
    # 9. a process of alice that still carries the docker group (gid 999)
    "/proc/4242/status": "Name:\tbash\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n"
                         "Groups:\t4 999 1000\n",
}
OWNERS = {"/home/alice/": (1000, 1000), "/home/alice/tools/backup.py": (1000, 1000),
          "/home/alice/tools/helpers.py": (1000, 1000), "/home/alice/tools/": (1000, 1000),
          "/home/alice/jobs/": (1000, 1000), "/home/alice/jobs/sync.sh": (1000, 1000),
          "/home/bob/cleanup.conf": (1001, 1001), "/home/bob/": (1001, 1001), "/etc/default/app": (1001, 1001),
          "/opt/metrics/venv/lib/python3.12/site-packages/": (0, 50),
          "/etc/systemd/system/legacy.service": (0, 50)}


def make(base):
    return build(str(base), FILES, OWNERS)
