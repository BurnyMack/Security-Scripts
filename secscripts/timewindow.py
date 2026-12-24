"""Sliding-window detection over timestamped events, and the logon rules on it.

The authentication tools (SSH, Windows, cloud) share these so that "too many
failures" means the same thing everywhere.
"""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
from collections.abc import Callable, Hashable, Iterable, Sequence
from datetime import datetime, timedelta
from typing import Any

from .tool import positive_int

Event = tuple[datetime, Any]


def bursts(
    events: Iterable[Event],
    threshold: int,
    window: timedelta,
    distinct: Callable[[Any], Hashable] | None = None,
) -> list[list[Event]]:
    """Groups of events in which ``threshold`` fell inside one ``window``.

    With ``distinct``, the threshold counts different values of that key rather
    than events. A burst keeps growing while events arrive within ``window`` of
    its latest one, so one sustained attack is reported once.
    """
    found: list[list[Event]] = []
    recent: deque[Event] = deque()
    counts: dict[Hashable, int] = defaultdict(int)
    current: list[Event] | None = None

    for index, (when, item) in enumerate(sorted(events, key=lambda e: e[0])):
        if current is not None:
            if when - current[-1][0] <= window:
                current.append((when, item))
                continue
            current = None
        key = distinct(item) if distinct else index
        recent.append((when, (key, item)))
        counts[key] += 1
        while when - recent[0][0] > window:
            old_key = recent.popleft()[1][0]
            counts[old_key] -= 1
            if not counts[old_key]:
                del counts[old_key]
        if len(counts) >= threshold:
            current = [(t, pair[1]) for t, pair in recent]
            found.append(current)
            recent.clear()
            counts.clear()
    return found


def add_logon_thresholds(parser: argparse.ArgumentParser) -> None:
    """The logon-attack thresholds as command-line flags."""
    options = (
        ("--failures", 10, "failed logons from one source that count as brute force"),
        ("--window", 5, "minutes within which brute force and spraying are counted"),
        ("--spray-users", 5, "different accounts tried from one source to count as spraying"),
        ("--success-after", 5, "failures before a success that make it suspicious"),
        ("--success-window", 10, "minutes before a success in which failures are counted"),
    )
    for flag, default, text in options:
        parser.add_argument(
            flag, type=positive_int, default=default, help=f"{text} (default: {default})"
        )


def logon_attacks(
    failures: Sequence[tuple[datetime, str, str]],
    successes: Sequence[tuple[datetime, str, str]],
    args: argparse.Namespace,
) -> list[dict[str, Any]]:
    """Find attacks in ``(time, source, user)`` failures and successes.

    Returns dicts with ``severity``, ``category``, ``summary``, ``timestamp``
    and ``details``, ready to turn into findings.
    """
    window = timedelta(minutes=args.window)
    lookback = timedelta(minutes=args.success_window)
    by_source: dict[str, list[Event]] = defaultdict(list)
    for when, source, user in failures:
        by_source[source].append((when, user))

    results = []

    def add(severity, category, summary, when, **details):
        results.append(
            {
                "severity": severity,
                "category": category,
                "summary": summary,
                "timestamp": when,
                "details": details,
            }
        )

    for source, events in by_source.items():
        for burst in bursts(events, args.failures, window):
            add(
                "medium",
                "brute-force",
                f"{len(burst)} failed logons from {source}",
                burst[0][0],
                source_address=source,
                count=len(burst),
                users=sorted({user for _, user in burst})[:20],
                last=burst[-1][0].isoformat(),
            )
        for burst in bursts(events, args.spray_users, window, distinct=str.lower):
            users = sorted({user.lower() for _, user in burst})
            add(
                "medium",
                "password-spray",
                f"{source} tried {len(users)} accounts",
                burst[0][0],
                source_address=source,
                users=users[:20],
            )

    reported = set()
    for when, source, user in sorted(successes):
        earlier = [t for t, _ in by_source.get(source, ()) if when - lookback <= t <= when]
        if len(earlier) >= args.success_after and (source, user) not in reported:
            reported.add((source, user))
            add(
                "high",
                "success-after-failures",
                f"{user} logged on from {source} after {len(earlier)} failures",
                when,
                source_address=source,
                user=user,
                failures=len(earlier),
            )
    return results
