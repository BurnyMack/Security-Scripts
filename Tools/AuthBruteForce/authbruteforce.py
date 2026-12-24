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
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from LogParse.LogParse import LogParse  # noqa: E402
from secscripts.findings import finding, parse_time  # noqa: E402
from secscripts.safeio import InputError, read_text  # noqa: E402
from secscripts.timewindow import add_logon_thresholds, logon_attacks  # noqa: E402
from secscripts.tool import build_tool_parser, run  # noqa: E402

TOOL = "authbruteforce"
MAX_LINE = 8192
MAX_REPEAT = 1000
# The user name is chosen by the attacker and may itself contain " from ...", so
# both patterns take the LAST " from <address> port <n>" on the line.
_FAILED = re.compile(r"^Failed \S+ for (?:invalid user )?(.*) from (\S+) port \d+(?: ssh\d)?$")
_ACCEPTED = re.compile(r"^Accepted \S+ for (.*) from (\S+) port \d+(?: ssh\d)?(?:: .*)?$")
_REPEATED = re.compile(r"^message repeated (\d+) times: \[ (.*)\]$")


def parse_offset(text: str) -> timezone:
    """``+01:00`` style offsets for --tz."""
    match = re.fullmatch(r"([+-])(\d\d):?(\d\d)", text)
    if not match:
        raise ValueError(f"not a UTC offset: {text!r}")
    delta = timedelta(hours=int(match[2]), minutes=int(match[3]))
    return timezone(delta if match[1] == "+" else -delta)


def syslog_times(stamps, year, zone, now):
    """Turn syslog timestamps (file order) into aware datetimes.

    Classic stamps get ``year`` for the first line, moving to the next year when
    the month runs backwards. Without ``year`` the latest is kept out of the
    future.
    """
    results, current, previous = [], year or now.year, None
    classic = []
    for stamp in stamps:
        if stamp[:1].isdigit():
            results.append(parse_time(stamp))
            continue
        try:
            # 2000 is a leap year, so "Feb 29" parses.
            parsed = datetime.strptime(f"2000 {stamp}", "%Y %b %d %H:%M:%S")
        except ValueError:
            results.append(None)
            continue
        if previous is not None and previous - parsed.month > 6:
            current += 1
        previous = parsed.month
        classic.append((len(results), parsed))
        try:
            results.append(parsed.replace(year=current, tzinfo=zone))
        except ValueError:  # 29 February in a common year
            results.append(None)
    if year is None and classic:
        latest = max((results[i] for i, _ in classic if results[i]), default=None)
        if latest and latest > now + timedelta(days=1):
            for index, _ in classic:
                if results[index]:
                    results[index] = results[index].replace(year=results[index].year - 1)
    return results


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
