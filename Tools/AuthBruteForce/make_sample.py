#!/usr/bin/env python3
"""
Write planted and clean SSH logs for authbruteforce.

Usage:
    python Tools/AuthBruteForce/make_sample.py samples/
"""

import sys
from pathlib import Path


def line(second, message):
    return f"Jan  1 10:{second // 60:02d}:{second % 60:02d} host sshd[100]: {message}\n"


def failed(second, user, address):
    return line(second, f"Failed password for invalid user {user} from {address} port 5000 ssh2")


def write(directory):
    directory = Path(directory)
    planted = directory / "auth.log"
    lines = [failed(i, "root", "203.0.113.5") for i in range(12)]
    lines.append(line(20, "Accepted password for root from 203.0.113.5 port 5001 ssh2"))
    lines += [failed(30 + i, name, "203.0.113.9") for i, name in enumerate("abcde")]
    lines.append(failed(40, "=cmd\x1b[31m", "203.0.113.5"))
    planted.write_text("".join(lines), encoding="utf-8")
    clean = directory / "clean_auth.log"
    clean.write_text(
        "".join(failed(i, "alice", "198.51.100.2") for i in range(3))
        + line(10, "Accepted publickey for alice from 198.51.100.2 port 5 ssh2: RSA SHA256:x"),
        encoding="utf-8",
    )
    bad = {"empty": b"", "binary": bytes(range(256)) * 16, "prose": b"not a log\n"}
    for name, content in bad.items():
        (directory / name).write_bytes(content)
    return {
        "planted": [str(planted), "--year", "2026"],
        "expected": {"brute-force", "password-spray", "success-after-failures"},
        "clean": [str(clean), "--year", "2026"],
        "bad": [[str(directory / name)] for name in [*bad, "missing"]],
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_sample.py OUTPUT_DIRECTORY")
    Path(sys.argv[1]).mkdir(parents=True, exist_ok=True)
    write(sys.argv[1])
