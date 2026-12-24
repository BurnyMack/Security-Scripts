#!/usr/bin/env python3
"""
Write planted and clean web logs for webattackdetector.

Usage:
    python Tools/WebAttackDetector/make_sample.py samples/
"""

import sys
from pathlib import Path


def apache(url, status=200, agent="Mozilla/5.0", client="203.0.113.5"):
    return (
        f'{client} - - [01/Jan/2026:10:00:00 +0000] "GET {url} HTTP/1.1" {status} 10 '
        f'"-" "{agent}"\n'
    )


def write(directory):
    directory = Path(directory)
    planted = directory / "access.log"
    planted.write_text(
        apache("/item?id=1+UNION+SELECT+password+FROM+users")
        + apache("/get?f=%252e%252e%252f%252e%252e%252fetc%252fpasswd", 404)
        + apache("/", agent="sqlmap/1.7")
        + apache("/uploads/shell.php?cmd=whoami\x1b"),
        encoding="utf-8",
    )
    iis = directory / "u_ex.log"
    iis.write_text(
        "#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip cs(User-Agent) sc-status\n"
        "2026-01-01 10:00:00 GET /p id=1'+or+'1'='1 203.0.113.7 Nikto/2.5 200\n",
        encoding="utf-8",
    )
    clean = directory / "clean.log"
    clean.write_text(
        apache("/index.html") + apache("/search?q=trade+union+news+selected"), encoding="utf-8"
    )
    bad = {"empty": b"", "binary": bytes(range(256)) * 16, "prose": b"not a log\n"}
    for name, content in bad.items():
        (directory / name).write_bytes(content)
    return {
        "planted": [str(planted)],
        "expected": {"sql-injection", "path-traversal", "scanner", "webshell"},
        "clean": [str(clean)],
        "bad": [[str(directory / name)] for name in [*bad, "missing"]],
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_sample.py OUTPUT_DIRECTORY")
    Path(sys.argv[1]).mkdir(parents=True, exist_ok=True)
    write(sys.argv[1])
