#!/usr/bin/env python3
"""
Write planted and clean Windows event exports for wineventhunter.

Usage:
    python Tools/WinEventHunter/make_sample.py samples/
"""

import csv
import sys
from pathlib import Path
from xml.sax.saxutils import escape

NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"


def event(number, second=0, **data):
    fields = "".join(f"<Data Name='{k}'>{escape(v)}</Data>" for k, v in data.items())
    stamp = f"2026-01-01T10:{second // 60:02d}:{second % 60:02d}.1234567Z"
    return (
        f"<Event xmlns='{NAMESPACE}'><System><EventID>{number}</EventID>"
        f"<TimeCreated SystemTime='{stamp}'/><Computer>ws1</Computer></System>"
        f"<EventData>{fields}</EventData></Event>\n"
    )


def write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        writer.writerow(["Id", "TimeCreated", "MachineName", "Message"])
        writer.writerows(rows)


def write(directory):
    directory = Path(directory)
    planted = directory / "security.xml"
    attacker = {"IpAddress": "203.0.113.5", "TargetUserName": "admin"}
    planted.write_text(
        "".join(event(4625, i, LogonType="10", **attacker) for i in range(12))
        + event(4624, 20, LogonType="10", **attacker)
        + event(4720, 30, TargetUserName="=evil")
        + event(4732, 31, TargetUserName="Administrators", TargetSid="S-1-5-32-544")
        + event(7045, 32, ServiceName="upd", ImagePath="C:\\Users\\Public\\a.exe")
        + event(4698, 33, TaskName="\\Updater")
        + event(1102, 34)
        + event(4104, 35, ScriptBlockText="IEX (New-Object Net.WebClient)"),
        encoding="utf-8",
    )
    clean = directory / "clean.xml"
    clean.write_text(
        event(4624, 1, IpAddress="10.0.0.2", TargetUserName="alice", LogonType="2")
        + event(4104, 2, ScriptBlockText="Get-ChildItem C:\\reports"),
        encoding="utf-8",
    )
    write_csv(
        directory / "security.csv",
        [
            (
                4625,
                f"1/1/2026 10:00:{i:02d} AM",
                "ws1",
                "An account failed to log on.\r\nSubject:\r\n\tAccount Name:\t\t-\r\n"
                "Account For Which Logon Failed:\r\n\tAccount Name:\t\tbob\r\n"
                "\tSource Network Address:\t203.0.113.8\r\n",
            )
            for i in range(12)
        ],
    )
    bad = {
        "empty": b"",
        "binary": bytes(range(256)) * 16,
        "truncated.xml": planted.read_bytes()[:300],
        "prose": b"not an export\n",
        "doctype.xml": b'<!DOCTYPE a [<!ENTITY x "y">]><Events/>',
    }
    for name, content in bad.items():
        (directory / name).write_bytes(content)
    return {
        "planted": [str(planted)],
        "expected": {
            "brute-force",
            "success-after-failures",
            "account-created",
            "group-member-added",
            "service-installed",
            "task-created",
            "log-cleared",
            "suspicious-powershell",
        },
        "clean": [str(clean)],
        "bad": [[str(directory / name)] for name in [*bad, "missing"]],
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_sample.py OUTPUT_DIRECTORY")
    Path(sys.argv[1]).mkdir(parents=True, exist_ok=True)
    write(sys.argv[1])
