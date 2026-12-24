"""Tests for the shared finding record and its safe output."""

import csv
import io
import json

import pytest

from secscripts import findings as f


def _render(records, fmt):
    buffer = io.StringIO()
    f.emit_findings(records, fmt, stream=buffer)
    return buffer.getvalue()


def test_finding_has_every_field_and_utc_time():
    record = f.finding("t", "low", "c", "s", timestamp="2026-01-01T12:00:00+02:00")
    assert tuple(record) == f.FIELDS
    assert record["timestamp"] == "2026-01-01T10:00:00+00:00"


def test_unknown_severity_rejected():
    with pytest.raises(ValueError):
        f.finding("t", "critical", "c", "s")


@pytest.mark.parametrize("value", ["", "nonsense", None])
def test_missing_time_is_blank(value):
    assert f.to_utc(value) == ""


@pytest.mark.parametrize("fmt", ["json", "csv", "text"])
def test_control_characters_never_reach_output(fmt):
    record = f.finding(
        "t", "high", "c", "\x1b[31mred\r\u202e", source="\x07", details={"k\x1b": "\x1b"}
    )
    out = _render([record], fmt)
    assert not [ch for ch in out if ch in "\x1b\x07\u202e"]


@pytest.mark.parametrize("payload", ["=1+1", "+cmd", "-2", "@SUM(A1)", "  =x"])
def test_csv_formulas_are_neutralised(payload):
    out = _render([f.finding("t", "low", "c", payload)], "csv")
    row = next(csv.DictReader(io.StringIO(out)))
    assert row["summary"].startswith("'")


def test_empty_json_is_a_list():
    assert json.loads(_render([], "json")) == []
