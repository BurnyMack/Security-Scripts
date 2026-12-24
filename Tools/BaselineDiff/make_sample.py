#!/usr/bin/env python3
"""
Write a baseline and a changed snapshot for baselinediff.

Usage:
    python Tools/BaselineDiff/make_sample.py samples/
    python Tools/BaselineDiff/baselinediff.py diff samples/before.json samples/after.json
"""

import copy
import json
import sys
from pathlib import Path


def write(directory):
    directory = Path(directory)
    before = {
        "version": 1,
        "users": {"root": {"uid": "0"}, "alice": {"uid": "1000"}},
        "services": ["ssh.service"],
        "ports": ["tcp 0.0.0.0:22"],
        "files": {"/etc/passwd": "a" * 64, "/etc/hosts": "b" * 64},
    }
    after = copy.deepcopy(before)
    after["users"]["=x\x1b"] = {"uid": "1001"}
    after["users"]["alice"] = {"uid": "0"}
    after["services"].append("upd.service")
    after["ports"].append("tcp 0.0.0.0:4444")
    after["files"]["/etc/passwd"] = "c" * 64
    after["files"]["/root/.ssh/authorized_keys"] = "d" * 64
    paths = {}
    for name, data in (("before", before), ("after", after)):
        paths[name] = directory / f"{name}.json"
        paths[name].write_text(json.dumps(data), encoding="utf-8")
    bad = {
        "empty": b"",
        "binary": bytes(range(256)) * 16,
        "truncated.json": paths["before"].read_bytes()[:40],
        "other.json": b'{"version": 1, "users": []}',
    }
    for name, content in bad.items():
        (directory / name).write_bytes(content)
    return {
        "planted": ["diff", str(paths["before"]), str(paths["after"])],
        "expected": {
            "user-added",
            "user-changed",
            "service-added",
            "port-opened",
            "file-added",
            "file-changed",
        },
        "clean": ["diff", str(paths["before"]), str(paths["before"])],
        "bad": [["diff", str(directory / name), str(paths["after"])] for name in [*bad, "missing"]],
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_sample.py OUTPUT_DIRECTORY")
    Path(sys.argv[1]).mkdir(parents=True, exist_ok=True)
    write(sys.argv[1])
