"""Time handling for log formats that omit the year or zone."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from .findings import parse_time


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
    future. Unreadable stamps give None.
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
        classic.append(len(results))
        try:
            results.append(parsed.replace(year=current, tzinfo=zone))
        except ValueError:  # 29 February in a common year
            results.append(None)
    if year is None:
        latest = max((results[i] for i in classic if results[i]), default=None)
        if latest and latest > now + timedelta(days=1):
            for index in classic:
                when = results[index]
                if when:
                    # 29 February has no equivalent a year earlier.
                    day = 28 if (when.month, when.day) == (2, 29) else when.day
                    results[index] = when.replace(year=when.year - 1, day=day)
    return results
