"""Tests specific to authbruteforce (the shared contract is in Tools/tests)."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from secscripts import testing

_DIR = Path(__file__).resolve().parents[1]
tool = testing.load_module(_DIR / "authbruteforce.py")
sample = testing.load_module(_DIR / "make_sample.py", "make_sample_auth_extra")


def _run(path, capsys, *argv):
    assert tool.main([str(path), "--output-format", "json", "-q", "--year", "2026", *argv]) == 0
    return json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("count,fires", [(10, True), (9, False)])
def test_brute_force_boundary(tmp_path, capsys, count, fires):
    path = tmp_path / "a"
    path.write_text("".join(sample.failed(i, "root", "203.0.113.5") for i in range(count)))
    assert any(r["category"] == "brute-force" for r in _run(path, capsys)) is fires


def test_user_name_cannot_spoof_the_source(tmp_path, capsys):
    path = tmp_path / "a"
    name = "x from 10.0.0.1 port 1"
    path.write_text("".join(sample.failed(i, name, "203.0.113.5") for i in range(10)))
    record = _run(path, capsys)[0]
    assert record["details"]["source_address"] == "203.0.113.5"


def test_repeated_messages_are_counted(tmp_path, capsys):
    path = tmp_path / "a"
    inner = "Failed password for root from 203.0.113.5 port 1 ssh2"
    path.write_text(sample.line(0, f"message repeated 9 times: [ {inner}]") + sample.line(1, inner))
    assert [r["category"] for r in _run(path, capsys)] == ["brute-force"]


def test_times_cross_new_year_and_never_land_in_the_future():
    now = datetime(2026, 1, 5, tzinfo=UTC)
    stamps = ["Dec 31 23:59:00", "Jan  1 00:01:00"]
    assert [t.year for t in tool.syslog_times(stamps, None, UTC, now)] == [2025, 2026]
    assert [t.year for t in tool.syslog_times(stamps, 2020, UTC, now)] == [2020, 2021]


def test_timezone_offset(tmp_path, capsys):
    path = tmp_path / "a"
    path.write_text("".join(sample.failed(i, "root", "203.0.113.5") for i in range(10)))
    assert _run(path, capsys, "--tz", "+02:00")[0]["timestamp"].startswith("2026-01-01T08:00")
    assert tool.main([str(path), "--tz", "bogus", "-q"]) == 1
