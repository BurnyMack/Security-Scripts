#!/usr/bin/env python3
"""
Write planted and clean sign-in exports for m365signintriage.

Usage:
    python Tools/M365SignInTriage/make_sample.py samples/
"""

import json
import sys
from pathlib import Path

LONDON = (51.5, -0.12, "GB")
SYDNEY = (-33.87, 151.2, "AU")


def signin(minute, user="a@example.com", address="203.0.113.5", place=LONDON, error=0,
           client="Browser"):  # fmt: skip
    latitude, longitude, country = place
    return {
        "createdDateTime": f"2026-01-01T{10 + minute // 60:02d}:{minute % 60:02d}:00Z",
        "userPrincipalName": user,
        "ipAddress": address,
        "clientAppUsed": client,
        "status": {"errorCode": error},
        "location": {
            "countryOrRegion": country,
            "geoCoordinates": {"latitude": latitude, "longitude": longitude},
        },
    }


def write(directory):
    directory = Path(directory)
    planted = directory / "signins.json"
    planted.write_text(
        json.dumps(
            [
                signin(0),
                signin(30, address="198.51.100.9", place=SYDNEY),
                signin(40, user="b@example.com", client="IMAP4"),
                *[signin(50, user="=c@x\x1b", address="192.0.2.7", error=50126)] * 12,
                signin(55, user="=c@x\x1b", address="192.0.2.7"),
                *[signin(60, user=f"u{i}@x", address="192.0.2.8", error=50126) for i in range(5)],
            ]
        ),
        encoding="utf-8",
    )
    clean = directory / "clean.csv"
    clean.write_text(
        "Date (UTC),Username,IP address,Status,Client app,Location\n"
        '2026-01-01T10:00:00Z,a@example.com,203.0.113.5,Success,Browser,"London, England, GB"\n'
        '2026-01-01T15:00:00Z,a@example.com,203.0.113.6,Success,Browser,"Paris, Paris, FR"\n',
        encoding="utf-8",
    )
    bad = {
        "empty": b"",
        "binary": bytes(range(256)) * 16,
        "truncated.json": planted.read_bytes()[:50],
        "other.csv": b"a,b\n1,2\n",
    }
    for name, content in bad.items():
        (directory / name).write_bytes(content)
    return {
        "planted": [str(planted)],
        "expected": {
            "impossible-travel",
            "legacy-auth",
            "brute-force",
            "password-spray",
            "success-after-failures",
        },
        "clean": [str(clean)],
        "bad": [[str(directory / name)] for name in [*bad, "missing"]],
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_sample.py OUTPUT_DIRECTORY")
    Path(sys.argv[1]).mkdir(parents=True, exist_ok=True)
    write(sys.argv[1])
