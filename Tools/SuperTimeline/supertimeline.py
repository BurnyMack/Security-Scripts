#!/usr/bin/env python3
"""
Merge findings, web and system logs, and CSV files into one UTC timeline.

Usage:
    python Tools/SuperTimeline/supertimeline.py findings.json access.log auth.log
    python Tools/SuperTimeline/supertimeline.py stamps.csv --time-column modified \\
        --since 2026-01-01T00:00:00

Requirements:
    secscripts (pip install -e .).

Accepts JSON or CSV written by the other analysis tools, Apache, IIS and syslog
files, and any CSV with a time column. Entries without a time are dropped and
counted.
"""

import csv
import io
import sys
from datetime import UTC, datetime
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from LogParse.LogParse import LogParse  # noqa: E402
from secscripts.findings import SEVERITIES, finding, parse_time  # noqa: E402
from secscripts.logtime import parse_offset, syslog_times  # noqa: E402
from secscripts.safeio import MAX_LINE, InputError, parse_json, read_text  # noqa: E402
from secscripts.tool import build_tool_parser, run  # noqa: E402

TOOL = "supertimeline"


def _from_record(record, source):
    """A finding written by another tool, keeping its own fields."""
    severity = record.get("severity")
    details = record.get("details")
    if isinstance(details, str):
        details = parse_json(details, source) if details else {}
    return finding(
        str(record.get("tool") or TOOL),
        severity if severity in SEVERITIES else "info",
        str(record.get("category") or "event"),
        str(record.get("summary") or ""),
        source=record.get("source") or source,
        timestamp=str(record.get("timestamp") or ""),
        details=details if isinstance(details, dict) else {},
    )


def _event(source, category, when, summary, details):
    return finding(
        TOOL, "info", category, summary[:500], source=source, timestamp=when, details=details
    )


def from_csv(text, source, time_column):
    csv.field_size_limit(16 * 1024 * 1024)
    try:
        reader = csv.DictReader(io.StringIO(text))
        columns = set(reader.fieldnames or ())
        if {"timestamp", "tool", "category"} <= columns and not time_column:
            return [_from_record(row, source) for row in reader]
        if time_column not in columns:
            raise InputError(f"{source} has no column {time_column!r} (see --time-column)")
        return [
            _event(
                source,
                "csv",
                row[time_column] or "",
                ", ".join(f"{k}={v}" for k, v in row.items() if k != time_column),
                {},
            )
            for row in reader
        ]
    except csv.Error as exc:
        raise InputError(f"{source} is not valid CSV: {exc}") from exc


def from_log(text, source, year, zone, logger):
    every = text.splitlines(keepends=True)
    lines = [x for x in every if len(x) <= MAX_LINE]
    parser = LogParse(source, lines=lines)
    log_format = parser.detect()
    if log_format not in ("apache", "iis", "syslog"):
        raise InputError(f"{source}: {log_format} logs have no timeline support")
    records = parser.parse(log_format)
    expected = sum(1 for x in every if x.strip() and not x.startswith("#"))
    if expected > len(records):
        logger.warning(
            "%s: skipped %d line(s) that could not be read", source, expected - len(records)
        )
    if log_format == "syslog":
        times = syslog_times([r["Timestamp"] for r in records], year, zone, datetime.now(UTC))
        return [
            _event(source, "syslog", when, f"{r['Process']}: {r['Message']}", {})
            for r, when in zip(records, times, strict=True)
        ]
    events = []
    for record in records:
        if log_format == "apache":
            try:
                when = datetime.strptime(record["timestamp"], "%d/%b/%Y:%H:%M:%S %z")
            except ValueError:
                when = None
            client, request = record["IP"], record["URL"]
        else:
            when = f"{record['Date']}T{record['Time']}"
            client = record["Client IP"]
            request = f"{record['HTTP Method']} {record['URL']}"
        events.append(
            _event(
                source,
                log_format,
                when,
                f"{client} {request} -> {record['Status Code']}",
                {"client": client},
            )
        )
    return events


def load(path, args, logger):
    text = read_text(path, args.max_bytes)
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        data = parse_json(text, path)
        if not isinstance(data, list) or not all(isinstance(r, dict) for r in data):
            raise InputError(f"{path} is not a list of findings")
        return [_from_record(record, path) for record in data]
    header = stripped.split("\n", 1)[0]
    is_findings = header.startswith("timestamp,tool,severity,")
    if args.time_column and args.time_column in header or is_findings:
        return from_csv(text, path, None if is_findings else args.time_column)
    return from_log(text, path, args.year, parse_offset(args.tz), logger)


def body(args, logger):
    bounds = {}
    for name in ("since", "until"):
        value = getattr(args, name)
        if value:
            bounds[name] = parse_time(value)
            if bounds[name] is None:
                raise InputError(f"--{name} is not an ISO-8601 time: {value}")

    events = []
    for path in args.paths:
        events.extend(load(path, args, logger))

    timed = [(parse_time(e["timestamp"]), e) for e in events]
    undated = sum(1 for when, _ in timed if when is None)
    if undated:
        logger.warning("dropped %d entries without a time", undated)
    return [
        event
        for when, event in sorted((t for t in timed if t[0]), key=lambda t: t[0])
        if not ("since" in bounds and when < bounds["since"])
        and not ("until" in bounds and when > bounds["until"])
    ]


def main(argv=None):
    parser = build_tool_parser("Merge logs and findings into one UTC timeline.", TOOL)
    parser.add_argument("paths", nargs="+", help="findings (json/csv), logs or CSV files")
    parser.add_argument("--time-column", help="time column of other CSV files (ISO-8601)")
    parser.add_argument("--since", help="drop entries before this time")
    parser.add_argument("--until", help="drop entries after this time")
    parser.add_argument("--year", type=int, help="year of classic syslog timestamps")
    parser.add_argument("--tz", default="+00:00", help="syslog time zone offset")
    return run(parser, body, argv)


if __name__ == "__main__":
    sys.exit(main())
