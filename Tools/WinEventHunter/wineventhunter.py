#!/usr/bin/env python3
"""
Hunt exported Windows event logs for logon attacks and attacker activity.

Usage:
    wevtutil qe Security /f:xml > security.xml
    python Tools/WinEventHunter/wineventhunter.py security.xml system.xml

    Get-WinEvent -LogName Security | Export-Csv security.csv -NoTypeInformation
    python Tools/WinEventHunter/wineventhunter.py security.csv --dayfirst

Requirements:
    secscripts (pip install -e .).

Raw .evtx files are not read: export them to XML (preferred) or CSV first.
"""

import csv
import io
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from secscripts.findings import finding, parse_time  # noqa: E402
from secscripts.indicators import ENCODED_POWERSHELL, PIPE_TO_SHELL  # noqa: E402
from secscripts.safeio import InputError, parse_xml, read_text  # noqa: E402
from secscripts.timewindow import add_logon_thresholds, logon_attacks  # noqa: E402
from secscripts.tool import build_tool_parser, run  # noqa: E402

TOOL = "wineventhunter"
ADMIN_SIDS = ("S-1-5-32-544", "-512", "-519")  # Administrators, Domain and Enterprise Admins
SUSPICIOUS_SCRIPT = re.compile(
    rf"{ENCODED_POWERSHELL}|{PIPE_TO_SHELL}"
    r"|\s-e(?:nc|ncodedcommand)\b|FromBase64String|DownloadString|DownloadFile|\bIEX\b"
    r"|Invoke-Expression|Invoke-Mimikatz|Net\.WebClient|-ExecutionPolicy\s+Bypass|AmsiUtils",
    re.IGNORECASE,
)
SUSPICIOUS_PATH = re.compile(
    r"\\temp\\|\\users\\public\\|\\appdata\\|powershell|cmd(?:\.exe)?\s+/c|%comspec%",
    re.IGNORECASE,
)
# "Field: value" lines in the rendered message of a CSV export.
_CSV_FIELDS = {
    "TargetUserName": r"Account Name",
    "IpAddress": r"Source Network Address",
    "LogonType": r"Logon Type",
    "ServiceName": r"Service Name",
    "ImagePath": r"Service File Name",
    "TaskName": r"Task Name",
    "GroupName": r"Group Name",
    "GroupSid": r"(?<=Group:\n)\s*Security ID|Group SID",
}


def _time(text, dayfirst):
    text = re.sub(r"(\.\d{6})\d+", r"\1", text.strip())
    parsed = parse_time(text)
    if parsed:
        return parsed
    day_month = "%d/%m/%Y" if dayfirst else "%m/%d/%Y"
    for layout in (f"{day_month} %H:%M:%S", f"{day_month} %I:%M:%S %p"):
        try:
            return datetime.strptime(text, layout).replace(tzinfo=UTC)
        except ValueError:
            pass
    return None


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def from_xml(text, name, dayfirst):
    """Events from ``wevtutil /f:xml`` output (with or without a root element)."""
    body = re.sub(r"<\?xml[^>]*\?>", "", text)
    root = parse_xml(f"<export>{body}</export>", name)
    for event in root.iter():
        if _local(event.tag) != "Event":
            continue
        record = {}
        for node in event.iter():
            tag = _local(node.tag)
            if tag == "EventID":
                record["id"] = (node.text or "").strip()
            elif tag == "TimeCreated":
                record["time"] = _time(node.get("SystemTime", ""), dayfirst)
            elif tag == "Computer":
                record["computer"] = node.text or ""
            elif tag == "Data" and node.get("Name"):
                record.setdefault(node.get("Name"), node.text or "")
            elif tag in ("SubjectUserName", "ServiceName", "ImagePath"):
                record.setdefault(tag, node.text or "")
        if record.get("id"):
            yield record


def from_csv(text, name, dayfirst):
    """Events from ``Get-WinEvent | Export-Csv`` or Event Viewer's "Save as CSV"."""
    csv.field_size_limit(16 * 1024 * 1024)
    lines = io.StringIO(text)
    if text.startswith("#TYPE"):
        lines.readline()
    try:
        reader = csv.DictReader(lines)
        columns = set(reader.fieldnames or ())
        if {"Id", "TimeCreated"} <= columns:
            number, when = "Id", "TimeCreated"
        elif {"Event ID", "Date and Time"} <= columns:
            number, when = "Event ID", "Date and Time"
        else:
            raise InputError(f"{name} lacks the event ID and time columns")
        for row in reader:
            # Event Viewer gives the message column no heading.
            message = row.get("Message") or "".join(row.get(None) or [])
            message = message.replace("\r\n", "\n")
            record = {
                "id": (row.get(number) or "").strip(),
                "time": _time(row.get(when) or "", dayfirst),
                "computer": row.get("MachineName") or "",
                "ScriptBlockText": message,
            }
            for key, label in _CSV_FIELDS.items():
                values = re.findall(rf"(?m)^[ \t]*(?:{label}):[ \t]*([^\n]*)", message)
                if values:
                    # The last "Account Name" is the target, not the reporter.
                    record[key] = values[-1].strip()
            yield record
    except csv.Error as exc:
        raise InputError(f"{name} is not valid CSV: {exc}") from exc


def read_events(path, max_bytes, dayfirst):
    text = read_text(path, max_bytes)
    reader = from_xml if text.lstrip().startswith("<") else from_csv
    events = list(reader(text, str(path), dayfirst))
    if not events:
        raise InputError(f"{path} contains no events")
    return events


def _describe(event):
    """(severity, category, summary) for a single notable event, or None."""
    number = event["id"]
    if number == "4720":
        return "medium", "account-created", f"account created: {event.get('TargetUserName', '?')}"
    if number in ("4728", "4732", "4756"):
        group = event.get("GroupName") or event.get("TargetUserName", "")
        sid = event.get("GroupSid") or event.get("TargetSid", "")
        admin = sid.endswith(ADMIN_SIDS) or "admin" in group.lower()
        member = event.get("MemberName") or event.get("MemberSid") or "an account"
        return (
            "high" if admin else "low",
            "group-member-added",
            f"{member} added to group {group or sid}",
        )
    if number == "7045":
        image = event.get("ImagePath", "")
        severity = "high" if SUSPICIOUS_PATH.search(image) else "medium"
        return severity, "service-installed", f"service {event.get('ServiceName', '?')}: {image}"
    if number == "4698":
        return "medium", "task-created", f"scheduled task created: {event.get('TaskName', '?')}"
    if number in ("1102", "104"):
        return "high", "log-cleared", f"an event log was cleared (event {number})"
    if number == "4104":
        match = SUSPICIOUS_SCRIPT.search(event.get("ScriptBlockText", ""))
        if match:
            return "high", "suspicious-powershell", f"script block uses {match[0].strip()}"
    return None


def body(args, logger):
    events = []
    for path in args.paths:
        events.extend((path, e) for e in read_events(path, args.max_bytes, args.dayfirst))
    logger.info("%d events", len(events))

    findings, failures, successes = [], [], []
    for path, event in events:
        when = event.get("time")
        if event["id"] in ("4624", "4625") and when:
            source = event.get("IpAddress", "-")
            if source in ("", "-", "::1", "127.0.0.1"):
                continue
            user = event.get("TargetUserName", "?")
            if event["id"] == "4625":
                failures.append((when, source, user))
            else:
                successes.append((when, source, user))
            continue
        described = _describe(event)
        if described:
            severity, category, summary = described
            findings.append(
                finding(
                    TOOL,
                    severity,
                    category,
                    summary[:500],
                    source=path,
                    timestamp=when,
                    details={"event_id": event["id"], "computer": event.get("computer", "")},
                )
            )
    findings.extend(
        finding(TOOL, source=",".join(args.paths), **result)
        for result in logon_attacks(failures, successes, args)
    )
    return findings


def main(argv=None):
    parser = build_tool_parser("Hunt exported Windows event logs.", TOOL)
    parser.add_argument("paths", nargs="+", help="XML or CSV exports")
    parser.add_argument(
        "--dayfirst", action="store_true", help="CSV dates are day/month/year, not month/day/year"
    )
    add_logon_thresholds(parser)
    return run(parser, body, argv)


if __name__ == "__main__":
    sys.exit(main())
