"""Tests specific to iocextract (the shared contract is in Tools/tests)."""

import json
from pathlib import Path

import pytest

from secscripts import indicators, testing

tool = testing.load_module(Path(__file__).resolve().parents[1] / "iocextract.py")


@pytest.mark.parametrize(
    "value",
    ["http://a.example.com/x", "https://8.8.8.8:8080/y", "bad@example.org", "8.8.8.8"],
)
def test_defang_round_trip(value):
    hidden = indicators.defang(value)
    assert hidden != value
    assert indicators.refang(hidden) == value


def test_utf16_strings_in_binary(tmp_path, capsys):
    path = tmp_path / "blob"
    path.write_bytes(b"\x01\x02\x00" + "http://wide.example.com/p".encode("utf-16-le"))
    assert tool.main([str(path), "--output-format", "json", "-q"]) == 0
    values = {r["summary"] for r in json.loads(capsys.readouterr().out)}
    assert "http://wide.example.com/p" in values


def test_empty_file_is_valid(tmp_path, capsys):
    path = tmp_path / "empty"
    path.write_bytes(b"")
    assert tool.main([str(path), "--output-format", "json", "-q"]) == 0
    assert json.loads(capsys.readouterr().out) == []


def test_file_names_and_versions_are_not_indicators():
    assert not indicators.extract("see report.docx, version 1.2.3, at 12:30:45")


@pytest.mark.parametrize("text", ["a." * 100_000, "a" * 200_000 + "@", "1:" * 100_000])
def test_hostile_repetition_finishes(text):
    indicators.extract(text)
