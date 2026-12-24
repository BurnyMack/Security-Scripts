#!/usr/bin/env python3
"""
Write a planted and a clean sample for iocextract.

Usage:
    python Tools/IOCExtract/make_sample.py samples/
"""

import sys
from pathlib import Path


def write(directory):
    directory = Path(directory)
    planted = directory / "report.txt"
    planted.write_text(
        "Beacon to hxxp://update.bad-domain[.]com/a.bin from 10.0.0.5\n"
        "C2 address 8.8.4[.]4 and 2606:4700:4700::1111\n"
        "Sender attacker[at]mail-bad[.]com \x1b[31m=HYPERLINK(1)\n"
        f"Payload SHA-256 {'a1' * 32}\n",
        encoding="utf-8",
    )
    clean = directory / "clean.txt"
    clean.write_text(
        "Restarted the service on 192.168.1.10 at 10:42. See notes.txt.\n", encoding="utf-8"
    )
    return {
        "planted": [str(planted)],
        "expected": {
            "ioc-url",
            "ioc-domain",
            "ioc-ipv4",
            "ioc-ipv6",
            "ioc-email",
            "ioc-sha256",
        },
        "clean": [str(clean)],
        # Any bytes are valid input, so only unreadable paths are errors.
        "bad": [[str(directory / "missing")], [str(directory)]],
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_sample.py OUTPUT_DIRECTORY")
    Path(sys.argv[1]).mkdir(parents=True, exist_ok=True)
    write(sys.argv[1])
