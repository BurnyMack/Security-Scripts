#!/usr/bin/env python3
"""
Find SQL injection, path traversal, scanners and webshells in web server logs.

Usage:
    python Tools/WebAttackDetector/webattackdetector.py access.log
    python Tools/WebAttackDetector/webattackdetector.py u_ex260101.log --format iis

Requirements:
    secscripts (pip install -e .).

Reads Apache common/combined and IIS W3C logs through LogParse. URLs are
percent-decoded (twice) before matching. Hits are grouped by client and attack.
"""

import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import unquote_plus

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from LogParse.LogParse import LogParse  # noqa: E402
from secscripts.findings import finding, parse_time  # noqa: E402
from secscripts.safeio import MAX_LINE, InputError, read_text  # noqa: E402
from secscripts.tool import build_tool_parser, run  # noqa: E402

TOOL = "webattackdetector"
_FLAGS = re.IGNORECASE
SQLI = re.compile(
    r"\bunion\b[\s/*()]{1,20}(?:all[\s/*()]{1,20})?select\b|'\s{0,5}or\s{1,5}'?\w{1,10}'?\s{0,5}="
    r"|\bsleep\s{0,3}\(\s{0,3}\d|information_schema|;\s{0,5}drop\s{1,5}table|waitfor\s{1,5}delay",
    _FLAGS,
)
TRAVERSAL = re.compile(
    r"(?:\.\.[/\\]){2}|/etc/passwd|/etc/shadow|\bwin\.ini\b|\bboot\.ini\b", _FLAGS
)
# A JNDI lookup, including the nested "${lower:j}" spellings used to hide it.
LOG4SHELL = re.compile(r"\$\{[^\n]{0,30}?(?:jndi\s*:|\$\{(?:lower|upper|env|sys|::-))", _FLAGS)
SCANNER = re.compile(
    r"sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wpscan|nuclei|acunetix|nessus|zgrab"
    r"|feroxbuster|\bffuf\b",
    _FLAGS,
)
WEBSHELL = re.compile(
    r"/(?:c99|r57|wso|b374k|shell|cmd|webshell|backdoor)\.(?:php\d?|aspx?|jsp)\b"
    r"|\.(?:php\d?|aspx?|jsp)\?(?:[^ ]*&)?(?:cmd|exec|command)=(?:whoami|id|ls|cat|dir|net|uname|powershell)\b",
    _FLAGS,
)


def _when(record):
    try:
        if "timestamp" in record:
            return datetime.strptime(record["timestamp"], "%d/%b/%Y:%H:%M:%S %z").astimezone(UTC)
        return parse_time(f"{record['Date']}T{record['Time']}")  # IIS logs in UTC
    except (ValueError, OverflowError):
        return None


def categories(url: str, agent: str, referrer: str = ""):
    """The attack categories a request matches."""
    decoded = unquote_plus(unquote_plus(url))
    if SQLI.search(decoded):
        yield "sql-injection"
    if TRAVERSAL.search(decoded):
        yield "path-traversal"
    if WEBSHELL.search(decoded):
        yield "webshell"
    if any(LOG4SHELL.search(value) for value in (decoded, agent, referrer)):
        yield "log4shell"
    if SCANNER.search(agent) or SCANNER.search(decoded):
        yield "scanner"


def _severity(category: str, succeeded: bool) -> str:
    if category == "scanner":
        return "low"
    return "high" if succeeded else "medium"


def body(args, logger):
    lines = read_text(args.path, args.max_bytes).splitlines(keepends=True)
    short = [x for x in lines if len(x) <= MAX_LINE]
    oversized = len(lines) - len(short)
    parser = LogParse(args.path, lines=short)
    log_format = args.format or parser.detect()
    if log_format not in ("apache", "iis"):
        raise InputError(f"{args.path} looks like {log_format}, not a web access log")
    records = parser.parse(log_format)
    if not records:
        raise InputError(f"{args.path} has no {log_format} requests")
    logger.info("%d requests (%s)", len(records), log_format)
    expected = sum(1 for x in lines if x.strip() and not x.startswith("#"))
    if expected > len(records):
        logger.warning("skipped %d line(s) that could not be read", expected - len(records))

    groups = {}
    for record in records:
        client = record.get("IP") or record.get("Client IP", "")
        url = record["URL"]
        status = record["Status Code"]
        for category in categories(url, record.get("User Agent", ""), record.get("Referrer", "")):
            key = (client, category, status.startswith("2"))
            group = groups.setdefault(
                key, {"count": 0, "first": _when(record), "example": url, "statuses": set()}
            )
            group["count"] += 1
            group["statuses"].add(status)

    findings = []
    if oversized:
        findings.append(
            finding(
                TOOL,
                "medium",
                "oversized-line",
                f"{oversized} line(s) over {MAX_LINE} characters were not examined",
                source=args.path,
            )
        )
    return findings + [
        finding(
            TOOL,
            _severity(category, succeeded),
            category,
            f"{group['count']} {category} request(s) from {client}"
            + (" answered with success" if succeeded else ""),
            source=args.path,
            timestamp=group["first"],
            details={
                "client": client,
                "count": group["count"],
                "statuses": sorted(group["statuses"]),
                "example": group["example"][:500],
            },
        )
        for (client, category, succeeded), group in groups.items()
    ]


def main(argv=None):
    parser = build_tool_parser("Find web attacks in Apache or IIS logs.", TOOL)
    parser.add_argument("path", help="access log")
    parser.add_argument("--format", choices=("apache", "iis"), help="default: auto-detect")
    return run(parser, body, argv)


if __name__ == "__main__":
    sys.exit(main())
