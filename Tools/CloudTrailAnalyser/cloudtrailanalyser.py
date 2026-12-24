#!/usr/bin/env python3
"""
Flag risky activity in exported AWS CloudTrail logs.

Usage:
    aws s3 cp s3://trail-bucket/AWSLogs/ logs/ --recursive
    python Tools/CloudTrailAnalyser/cloudtrailanalyser.py logs/ --allowed-regions eu-west-2

Requirements:
    secscripts (pip install -e .).

Reads delivered log files (.json or .json.gz) and "aws cloudtrail lookup-events"
output, offline. No AWS credentials are used.
"""

import sys
from collections import defaultdict
from datetime import timedelta
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from secscripts.findings import finding, parse_time  # noqa: E402
from secscripts.safeio import InputError, decode_text, gunzip, parse_json, read_bytes  # noqa: E402
from secscripts.timewindow import bursts  # noqa: E402
from secscripts.tool import build_tool_parser, positive_int, run  # noqa: E402

TOOL = "cloudtrailanalyser"
LOGGING_EVENTS = {
    "StopLogging": "high",
    "DeleteTrail": "high",
    "UpdateTrail": "medium",
    "PutEventSelectors": "medium",
    "DeleteFlowLogs": "high",
    "DeleteDetector": "high",
    "StopConfigurationRecorder": "high",
}
CREDENTIAL_EVENTS = {"CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile", "CreateUser"}
DENIED = ("AccessDenied", "UnauthorizedOperation", "Client.UnauthorizedOperation",
          "AccessDeniedException")  # fmt: skip


def log_files(paths):
    for name in paths:
        path = Path(name)
        if path.is_dir():
            found = sorted(
                p for p in path.rglob("*") if p.name.endswith((".json", ".json.gz"))
                and p.is_file() and not p.is_symlink()
            )  # fmt: skip
            if not found:
                raise InputError(f"no .json or .json.gz files under {path}")
            yield from found
        else:
            yield path


def load_events(path, max_bytes):
    data = read_bytes(path, max_bytes)
    if data.startswith(b"\x1f\x8b"):
        data = gunzip(data, max_bytes)
    document = parse_json(decode_text(data, str(path)), str(path))
    if isinstance(document, dict) and isinstance(document.get("Records"), list):
        events = document["Records"]
    elif isinstance(document, dict) and isinstance(document.get("Events"), list):
        events = [
            parse_json(e.get("CloudTrailEvent", ""), str(path))
            for e in document["Events"]
            if isinstance(e, dict)
        ]
    else:
        raise InputError(f"{path} is not a CloudTrail export (no Records or Events)")
    return [e for e in events if isinstance(e, dict)]


def identity(event):
    who = event.get("userIdentity") or {}
    return who.get("arn") or who.get("userName") or who.get("principalId") or who.get("type", "?")


def body(args, logger):
    events = []
    for path in log_files(args.paths):
        events.extend((str(path), e) for e in load_events(path, args.max_bytes))
    logger.info("%d events", len(events))

    findings = []
    denied = defaultdict(list)
    regions = {}

    def add(severity, category, summary, source, when, **details):
        findings.append(
            finding(
                TOOL, severity, category, summary, source=source, timestamp=when, details=details
            )  # fmt: skip
        )

    for source, event in events:
        who = event.get("userIdentity") or {}
        name = str(event.get("eventName", "?"))
        when = parse_time(event.get("eventTime", ""))
        region = event.get("awsRegion", "")
        error = str(event.get("errorCode", ""))
        common = {
            "identity": identity(event),
            "source_address": event.get("sourceIPAddress", ""),
            "region": region,
            "error": error,
        }
        attempted = f" (failed: {error})" if error else ""
        # AWS services acting for the account are not someone using root.
        if who.get("type") == "Root" and not who.get("invokedBy"):
            add("high", "root-use", f"root user called {name}{attempted}", source, when, **common)
        if name in LOGGING_EVENTS:
            add(LOGGING_EVENTS[name], "logging-changed",
                f"{identity(event)} called {name}{attempted}", source, when, **common)  # fmt: skip
        if name in CREDENTIAL_EVENTS:
            add("low" if error else "medium", "new-credentials",
                f"{identity(event)} called {name}{attempted}", source, when, **common)  # fmt: skip
        if error in DENIED and when:
            denied[identity(event)].append((when, name))
        if args.allowed_regions and region and region not in args.allowed_regions:
            group = regions.setdefault(region, {"count": 0, "first": when, "source": source,
                                                "calls": set()})  # fmt: skip
            group["count"] += 1
            group["calls"].add(name)

    for who, attempts in denied.items():
        for burst in bursts(attempts, args.denied, timedelta(minutes=args.window)):
            add("medium", "access-denied-burst", f"{len(burst)} denied calls by {who}",
                "", burst[0][0], identity=who, calls=sorted({n for _, n in burst})[:20])  # fmt: skip
    for region, group in regions.items():
        add("medium", "unusual-region", f"{group['count']} call(s) in {region}",
            group["source"], group["first"], calls=sorted(group["calls"])[:20])  # fmt: skip
    return findings


def main(argv=None):
    parser = build_tool_parser("Flag risky activity in CloudTrail exports.", TOOL)
    parser.add_argument("paths", nargs="+", help="log files or directories")
    parser.add_argument(
        "--allowed-regions",
        type=lambda text: set(text.split(",")),
        help="comma-separated regions you use; activity elsewhere is reported",
    )
    parser.add_argument(
        "--denied", type=positive_int, default=10,
        help="denied calls by one identity that count as a burst (default: 10)",
    )  # fmt: skip
    parser.add_argument(
        "--window", type=positive_int, default=5, help="burst window in minutes (default: 5)"
    )
    return run(parser, body, argv)


if __name__ == "__main__":
    sys.exit(main())
