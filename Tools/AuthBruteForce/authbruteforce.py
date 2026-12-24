#!/usr/bin/env python3
"""
Find brute-force, password-spray and success-after-failure attacks in SSH logs.

Usage:
    python Tools/AuthBruteForce/authbruteforce.py /var/log/auth.log
    python Tools/AuthBruteForce/authbruteforce.py secure --year 2026 --failures 20

Requirements:
    secscripts (pip install -e .).

Reads classic ("Jan  1 10:00:00") and ISO-8601 syslog timestamps. Classic
timestamps carry no year or zone: see --year and --tz.
"""

import re
import sys
from datetime import UTC, datetime
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from LogParse.LogParse import LogParse  # noqa: E402
from secscripts.findings import finding  # noqa: E402
from secscripts.logtime import parse_offset, syslog_times  # noqa: E402
from secscripts.safeio import MAX_LINE, InputError, read_text  # noqa: E402
from secscripts.timewindow import add_logon_thresholds, logon_attacks  # noqa: E402
from secscripts.tool import build_tool_parser, run  # noqa: E402

TOOL = "authbruteforce"
MAX_REPEAT = 1000
# The user name is chosen by the attacker and may itself contain " from ...", so
# both patterns take the LAST " from <address> port <n>" on the line.
_FAILED = re.compile(
    r"^Failed \S+ for (?:invalid user )?(.*) from (\S+) port \d+(?: ssh\d)?(?:: .*)?$"
)
_ACCEPTED = re.compile(r"^Accepted \S+ for (.*) from (\S+) port \d+(?: ssh\d)?(?:: .*)?$")
_REPEATED = re.compile(r"^message repeated (\d+) times: \[ (.*)\]$")


def body(args, logger):
    zone = parse_offset(args.tz)
    lines = read_text(args.path, args.max_bytes).splitlines()
    records = LogParse(args.path, lines=[x for x in lines if len(x) <= MAX_LINE]).parse("syslog")
    if not records:
        raise InputError(f"{args.path} has no syslog lines")
    logger.info("%d of %d lines parsed", len(records), len(lines))

    times = syslog_times([r["Timestamp"] for r in records], args.year, zone, datetime.now(UTC))
    failures, successes = [], []
    for record, when in zip(records, times, strict=True):
        if when is None or not record["Process"].startswith("sshd"):
            continue
        message, repeat = record["Message"], 1
        repeated = _REPEATED.match(message)
        if repeated:
            repeat, message = min(int(repeated[1]), MAX_REPEAT), repeated[2]
        if match := _FAILED.match(message):
            failures.extend([(when, match[2], match[1])] * repeat)
        elif match := _ACCEPTED.match(message):
            successes.append((when, match[2], match[1]))

    return [
        finding(TOOL, source=args.path, **result)
        for result in logon_attacks(failures, successes, args)
    ]


def main(argv=None):
    parser = build_tool_parser("Find SSH brute-force and password-spray attacks.", TOOL)
    parser.add_argument("path", help="auth.log or secure")
    parser.add_argument("--year", type=int, help="year of the first line (classic timestamps)")
    parser.add_argument("--tz", default="+00:00", help="log time zone offset (default: +00:00)")
    add_logon_thresholds(parser)
    return run(parser, body, argv)


if __name__ == "__main__":
    sys.exit(main())
