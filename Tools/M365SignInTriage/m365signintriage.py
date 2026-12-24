#!/usr/bin/env python3
"""
Triage Microsoft 365 / Entra ID sign-in exports.

Usage:
    python Tools/M365SignInTriage/m365signintriage.py signins.json
    python Tools/M365SignInTriage/m365signintriage.py InteractiveSignIns.csv --max-speed 800

Requirements:
    secscripts (pip install -e .).

Reads the JSON or CSV download from the Entra sign-in logs, or Graph
/auditLogs/signIns output, offline. Reports impossible travel, brute force and
spraying, success after failures, and legacy authentication.
"""

import math
import sys
from collections import defaultdict
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from secscripts.findings import finding, parse_time  # noqa: E402
from secscripts.records import load_records  # noqa: E402
from secscripts.safeio import InputError  # noqa: E402
from secscripts.timewindow import add_logon_thresholds, logon_attacks  # noqa: E402
from secscripts.tool import build_tool_parser, run  # noqa: E402

TOOL = "m365signintriage"
LEGACY_CLIENTS = (
    "imap", "pop3", "smtp", "exchange activesync", "exchange web services", "mapi",
    "other clients", "autodiscover", "offline address book", "exchange online powershell",
    "reporting web services", "outlook anywhere",
)  # fmt: skip
MIN_TRAVEL_KM = 100


def _number(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def normalise(record):
    """One sign-in from either the JSON or the CSV column names."""
    lower = {str(k).strip().lower(): v for k, v in record.items()}
    location = lower.get("location")
    latitude, longitude = lower.get("latitude"), lower.get("longitude")
    if isinstance(location, dict):
        country = location.get("countryOrRegion") or ""
        point = location.get("geoCoordinates") or {}
        latitude, longitude = point.get("latitude"), point.get("longitude")
    else:
        country = str(location or "").rsplit(",", 1)[-1].strip()
    status = lower.get("status")
    if isinstance(status, dict):
        succeeded = str(status.get("errorCode")) == "0"
        failed = not succeeded
    else:
        succeeded = str(status).strip().lower() == "success"
        failed = str(status).strip().lower() == "failure"
    latitude, longitude = _number(latitude), _number(longitude)
    return {
        "time": parse_time(lower.get("createddatetime") or lower.get("date (utc)") or ""),
        "user": str(lower.get("userprincipalname") or lower.get("username") or "").lower(),
        "address": str(lower.get("ipaddress") or lower.get("ip address") or ""),
        "client": str(lower.get("clientappused") or lower.get("client app") or ""),
        "country": str(country),
        "point": None if latitude is None or longitude is None else (latitude, longitude),
        "succeeded": succeeded,
        "failed": failed,
    }


def distance_km(first, second):
    lat1, lon1, lat2, lon2 = map(math.radians, (*first, *second))
    a = (
        math.sin((lat2 - lat1) / 2) ** 2
        + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    )
    return 2 * 6371 * math.asin(math.sqrt(min(1.0, a)))


def travel(previous, current, max_speed, hours_apart):
    """(severity, explanation) if the two successful sign-ins are implausible."""
    hours = (current["time"] - previous["time"]).total_seconds() / 3600
    if previous["point"] and current["point"]:
        distance = distance_km(previous["point"], current["point"])
        if distance > MIN_TRAVEL_KM and (not hours or distance / hours > max_speed):
            return "high", f"{distance:.0f} km in {hours:.1f} h"
        return None
    countries = previous["country"], current["country"]
    if all(countries) and countries[0] != countries[1] and hours < hours_apart:
        return "medium", f"{countries[0]} then {countries[1]} within {hours:.1f} h"
    return None


def body(args, logger):
    signins = [normalise(r) for r in load_records(args.path, args.max_bytes)]
    signins = sorted((s for s in signins if s["time"] and s["user"]), key=lambda s: s["time"])
    if not signins:
        raise InputError(f"{args.path} has no sign-ins with a time and user")
    logger.info("%d sign-ins", len(signins))

    findings = []

    def add(severity, category, summary, when, **details):
        findings.append(
            finding(
                TOOL, severity, category, summary, source=args.path, timestamp=when, details=details
            )  # fmt: skip
        )

    last, legacy = {}, defaultdict(list)
    for current in signins:
        if not current["succeeded"]:
            continue
        previous = last.get(current["user"])
        if previous and previous["address"] != current["address"]:
            result = travel(previous, current, args.max_speed, args.travel_hours)
            if result:
                add(result[0], "impossible-travel", f"{current['user']}: {result[1]}",
                    current["time"], user=current["user"], from_address=previous["address"],
                    to_address=current["address"])  # fmt: skip
        last[current["user"]] = current
        if current["client"].lower().startswith(LEGACY_CLIENTS):
            legacy[current["user"], current["client"]].append(current)

    for (user, client), used in legacy.items():
        add("medium", "legacy-auth", f"{user} signed in {len(used)} time(s) with {client}",
            used[0]["time"], user=user, client=client,
            addresses=sorted({s["address"] for s in used})[:20])  # fmt: skip

    failures = [(s["time"], s["address"], s["user"]) for s in signins if s["failed"]]
    successes = [(s["time"], s["address"], s["user"]) for s in signins if s["succeeded"]]
    findings.extend(
        finding(TOOL, source=args.path, **result)
        for result in logon_attacks(failures, successes, args)
    )
    return findings


def main(argv=None):
    parser = build_tool_parser("Triage Microsoft 365 sign-in exports.", TOOL)
    parser.add_argument("path", help="sign-in export (JSON or CSV)")
    parser.add_argument(
        "--max-speed", type=float, default=900,
        help="km/h above which travel is impossible (default: 900)",
    )  # fmt: skip
    parser.add_argument(
        "--travel-hours", type=float, default=1,
        help="without coordinates, a country change within this many hours is reported "
        "(default: 1)",
    )  # fmt: skip
    add_logon_thresholds(parser)
    return run(parser, body, argv)


if __name__ == "__main__":
    sys.exit(main())
