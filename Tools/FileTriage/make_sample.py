#!/usr/bin/env python3
"""
Write planted and clean samples for filetriage.

Usage:
    python Tools/FileTriage/make_sample.py samples/

The "executable" is the two-byte MZ marker followed by pseudo-random bytes. It
cannot run.
"""

import hashlib
import sys
from pathlib import Path


def _noise(size):
    blocks = (hashlib.sha256(str(i).encode()).digest() for i in range(size // 32 + 1))
    return b"".join(blocks)[:size]


def write(directory):
    directory = Path(directory)
    planted = directory / "planted"
    planted.mkdir(exist_ok=True)
    (planted / "invoice.pdf.exe").write_bytes(b"MZ" + _noise(8192))
    (planted / "photo.jpg").write_bytes(b"MZ" + bytes(64))
    (planted / "run.txt").write_text(
        "powershell.exe -nop -enc SQBFAFgA\n# http://bad-site.com/a\n", encoding="utf-8"
    )
    clean = directory / "clean"
    clean.mkdir(exist_ok=True)
    (clean / "notes.txt").write_text("Meeting moved to Tuesday.\n" * 100, encoding="utf-8")
    (clean / "empty.log").write_bytes(b"")
    return {
        "planted": [str(planted)],
        "expected": {"type-mismatch", "double-extension", "high-entropy", "suspicious-strings"},
        "clean": [str(clean)],
        # Any bytes are valid input, so only unreadable paths are errors.
        "bad": [
            [str(directory / "missing")],
            [str(planted), "--max-bytes", "10"],
            [str(planted), "--max-files", "1"],
        ],
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_sample.py OUTPUT_DIRECTORY")
    Path(sys.argv[1]).mkdir(parents=True, exist_ok=True)
    write(sys.argv[1])
