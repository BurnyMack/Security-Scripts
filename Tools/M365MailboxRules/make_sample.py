#!/usr/bin/env python3
"""
Write planted and clean audit exports for m365mailboxrules.

Usage:
    python Tools/M365MailboxRules/make_sample.py samples/
"""

import csv
import json
import sys
from pathlib import Path


def event(operation, user="alice@example.com", **parameters):
    return {
        "CreationTime": "2026-01-01T10:00:00",
        "Operation": operation,
        "UserId": user,
        "ClientIP": "203.0.113.5",
        "Parameters": [{"Name": k, "Value": v} for k, v in parameters.items()],
    }


def write_csv(path, events):
    with open(path, "w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        writer.writerow(["CreationDate", "Operations", "AuditData"])
        writer.writerows(["", e["Operation"], json.dumps(e)] for e in events)


def write(directory):
    directory = Path(directory)
    consent = event("Consent to application.")
    consent["ModifiedProperties"] = [{"NewValue": "Scope: Mail.Read offline_access"}]
    planted = directory / "audit.csv"
    write_csv(
        planted,
        [
            event("New-InboxRule", Name=".", ForwardTo="drop@evil.example.net",
                  SubjectContainsWords="invoice", DeleteMessage="True"),
            event("Set-Mailbox", user="=b\x1b@example.com",
                  ForwardingSmtpAddress="smtp:x@other.example.org"),
            consent,
        ],
    )  # fmt: skip
    clean = directory / "clean.json"
    clean.write_text(
        json.dumps(
            [
                event("New-InboxRule", Name="News", MoveToFolder="Newsletters"),
                event("Set-InboxRule", Name="Team", ForwardTo="bob@example.com"),
                event("MailItemsAccessed"),
            ]
        ),
        encoding="utf-8",
    )
    bad = {
        "empty": b"",
        "binary": bytes(range(256)) * 16,
        "truncated.json": clean.read_bytes()[:50],
        "other.csv": b"a,b\n1,2\n",
    }
    for name, content in bad.items():
        (directory / name).write_bytes(content)
    return {
        "planted": [str(planted)],
        "expected": {"external-forwarding", "hiding-rule", "disguised-rule", "app-consent"},
        "clean": [str(clean)],
        "bad": [[str(directory / name)] for name in [*bad, "missing"]],
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_sample.py OUTPUT_DIRECTORY")
    Path(sys.argv[1]).mkdir(parents=True, exist_ok=True)
    write(sys.argv[1])
