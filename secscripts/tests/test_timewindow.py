"""Boundary tests for the sliding window and the logon rules."""

import argparse
from datetime import datetime, timedelta

import pytest

from secscripts import timewindow as tw

START = datetime(2026, 1, 1)
MINUTE = timedelta(minutes=1)


def _events(*seconds, items=None):
    items = items or [str(i) for i in range(len(seconds))]
    return [(START + timedelta(seconds=s), item) for s, item in zip(seconds, items, strict=True)]


def test_threshold_boundary():
    assert len(tw.bursts(_events(0, 30, 60), 3, MINUTE)) == 1
    assert tw.bursts(_events(0, 30), 3, MINUTE) == []
    assert tw.bursts(_events(0, 30, 61), 3, MINUTE) == []


def test_sustained_attack_is_one_burst_and_a_gap_starts_another():
    found = tw.bursts(_events(0, 1, 2, 30, 60, 500, 501, 502), 3, MINUTE)
    assert [len(burst) for burst in found] == [5, 3]


def test_distinct_counts_values():
    same = _events(0, 1, 2, items=["a", "A", "a"])
    assert tw.bursts(same, 2, MINUTE, distinct=str.lower) == []
    assert tw.bursts(_events(0, 1, items=["a", "b"]), 2, MINUTE, distinct=str.lower)


def _args(*argv):
    parser = argparse.ArgumentParser()
    tw.add_logon_thresholds(parser)
    return parser.parse_args(argv)


@pytest.mark.parametrize("count,offset,fires", [(5, 600, True), (4, 600, False), (5, 700, False)])
def test_success_after_failures_boundary(count, offset, fires):
    failures = [(START + timedelta(seconds=i), "ip", "root") for i in range(count)]
    success = [(START + timedelta(seconds=offset), "ip", "root")]
    categories = {r["category"] for r in tw.logon_attacks(failures, success, _args())}
    assert ("success-after-failures" in categories) is fires


@pytest.mark.parametrize("flag", ["--failures", "--window", "--spray-users"])
def test_thresholds_must_be_positive(flag):
    with pytest.raises(SystemExit):
        _args(flag, "0")
