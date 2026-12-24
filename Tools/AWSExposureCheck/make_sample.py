#!/usr/bin/env python3
"""
Write planted and clean AWS export folders for awsexposurecheck.

Usage:
    python Tools/AWSExposureCheck/make_sample.py samples/
"""

import json
import sys
from pathlib import Path

HEADER = (
    "user,password_enabled,mfa_active,access_key_1_active,access_key_1_last_rotated,"
    "access_key_2_active,access_key_2_last_rotated\n"
)


def _group(port, cidr="0.0.0.0/0"):
    return {
        "GroupName": "=web\x1b",
        "GroupId": "sg-1",
        "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": cidr}]}
        ],
    }


def _put(folder, name, content):
    text = content if isinstance(content, str) else json.dumps(content)
    (folder / name).write_text(text, encoding="utf-8")


def write(directory):
    directory = Path(directory)
    planted = directory / "planted"
    planted.mkdir(exist_ok=True)
    _put(planted, "groups.json", {"SecurityGroups": [_group(22)]})
    _put(planted, "acl.json", {
        "Owner": {},
        "Grants": [{
            "Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
            "Permission": "READ",
        }],
    })  # fmt: skip
    _put(planted, "report.csv", HEADER
         + "<root_account>,not_supported,false,true,2020-01-01T00:00:00+00:00,false,N/A\n"
         + "bob,true,false,false,N/A,false,N/A\n")  # fmt: skip
    clean = directory / "clean"
    clean.mkdir(exist_ok=True)
    _put(clean, "groups.json", {"SecurityGroups": [_group(443), _group(22, "10.0.0.0/8")]})
    _put(clean, "report.csv",
         HEADER + "alice,true,true,true,2025-12-01T00:00:00+00:00,false,N/A\n")  # fmt: skip
    bad = []
    for name, content in (
        ("nothing", None),
        ("binary", bytes(range(256)) * 16),
        ("empty", b""),
        ("truncated", b'{"SecurityGroups": ['),
    ):
        folder = directory / f"bad_{name}"
        folder.mkdir(exist_ok=True)
        if content is not None:
            (folder / "x.json").write_bytes(content)
        bad.append([str(folder)])
    when = ["--as-of", "2026-01-01T00:00:00Z"]
    return {
        "planted": [str(planted), *when],
        "expected": {
            "open-security-group",
            "public-bucket",
            "no-mfa",
            "root-access-key",
            "old-access-key",
        },
        "clean": [str(clean), *when],
        "bad": [*bad, [str(directory / "missing")]],
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_sample.py OUTPUT_DIRECTORY")
    Path(sys.argv[1]).mkdir(parents=True, exist_ok=True)
    write(sys.argv[1])
