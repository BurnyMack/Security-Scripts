#!/usr/bin/env python3
"""
Write planted and clean CloudTrail exports for cloudtrailanalyser.

Usage:
    python Tools/CloudTrailAnalyser/make_sample.py samples/
"""

import gzip
import json
import sys
from pathlib import Path


def event(name, second=0, kind="IAMUser", region="eu-west-2", error=None):
    record = {
        "eventTime": f"2026-01-01T10:{second // 60:02d}:{second % 60:02d}Z",
        "eventName": name,
        "awsRegion": region,
        "sourceIPAddress": "203.0.113.5",
        "userIdentity": {"type": kind, "arn": f"arn:aws:iam::111111111111:{kind.lower()}/x"},
    }
    if error:
        record["errorCode"] = error
    return record


def write(directory):
    directory = Path(directory)
    records = [
        event("ConsoleLogin", kind="Root"),
        event("StopLogging", 1),
        event("CreateAccessKey", 2),
        event("RunInstances", 3, region="ap-south-1"),
        *[event("ListBuckets", 10 + i, error="AccessDenied") for i in range(10)],
        event("=cmd\x1b[31m", 30, kind="Root"),
    ]
    planted = directory / "planted.json.gz"
    planted.write_bytes(gzip.compress(json.dumps({"Records": records}).encode()))
    clean = directory / "clean.json"
    clean.write_text(json.dumps({"Records": [event("DescribeInstances")]}), encoding="utf-8")
    bad = {
        "empty.json": b"",
        "binary.json": bytes(range(256)) * 16,
        "truncated.json.gz": planted.read_bytes()[:60],
        "other.json": b'{"hello": 1}',
    }
    for name, content in bad.items():
        (directory / name).write_bytes(content)
    (directory / "nothing").mkdir(exist_ok=True)
    regions = ["--allowed-regions", "eu-west-2"]
    return {
        "planted": [str(planted), *regions],
        "expected": {
            "root-use",
            "logging-changed",
            "new-credentials",
            "unusual-region",
            "access-denied-burst",
        },
        "clean": [str(clean), *regions],
        "bad": [[str(directory / name)] for name in [*bad, "missing", "nothing"]],
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_sample.py OUTPUT_DIRECTORY")
    Path(sys.argv[1]).mkdir(parents=True, exist_ok=True)
    write(sys.argv[1])
