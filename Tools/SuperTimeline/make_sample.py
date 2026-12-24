#!/usr/bin/env python3
"""
Write planted and clean inputs for supertimeline.

Usage:
    python Tools/SuperTimeline/make_sample.py samples/
"""

import json
import sys
from pathlib import Path


def write(directory):
    directory = Path(directory)
    findings = directory / "findings.json"
    findings.write_text(
        json.dumps(
            [
                {
                    "timestamp": "2026-01-01T10:05:00+00:00",
                    "tool": "authbruteforce",
                    "severity": "high",
                    "category": "success-after-failures",
                    "source": "auth.log",
                    "summary": "=root logged on \x1b[31m",
                    "details": {"user": "root"},
                }
            ]
        ),
        encoding="utf-8",
    )
    access = directory / "access.log"
    access.write_text(
        '1.2.3.4 - - [01/Jan/2026:12:00:00 +0200] "GET /a HTTP/1.1" 200 5\n', encoding="utf-8"
    )
    syslog = directory / "auth.log"
    syslog.write_text("Jan  1 10:10:00 host sshd[1]: session opened\n", encoding="utf-8")
    stamps = directory / "stamps.csv"
    stamps.write_text("path,modified\n/tmp/a,2026-01-01T09:00:00Z\n", encoding="utf-8")
    common = ["--year", "2026", "--time-column", "modified"]
    bad = {
        "empty": b"",
        "binary": bytes(range(256)) * 16,
        "truncated.json": findings.read_bytes()[:40],
        "prose": b"not a log\n",
    }
    for name, content in bad.items():
        (directory / name).write_bytes(content)
    return {
        "planted": [str(findings), str(access), str(syslog), str(stamps), *common],
        "expected": {"success-after-failures"},
        "clean": [str(access), str(syslog), str(stamps), *common],
        "bad": [[str(directory / name)] for name in [*bad, "missing"]],
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_sample.py OUTPUT_DIRECTORY")
    Path(sys.argv[1]).mkdir(parents=True, exist_ok=True)
    write(sys.argv[1])
