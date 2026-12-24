"""Tests specific to wineventhunter (the shared contract is in Tools/tests)."""

import json
from pathlib import Path

from secscripts import testing

_DIR = Path(__file__).resolve().parents[1]
tool = testing.load_module(_DIR / "wineventhunter.py")
sample = testing.load_module(_DIR / "make_sample.py", "make_sample_winevent_extra")


def _run(path, capsys):
    assert tool.main([str(path), "--output-format", "json", "-q"]) == 0
    return json.loads(capsys.readouterr().out)


def test_csv_export_uses_the_target_account(tmp_path, capsys):
    sample.write(tmp_path)
    records = _run(tmp_path / "security.csv", capsys)
    assert [r["category"] for r in records] == ["brute-force"]
    assert records[0]["details"]["users"] == ["bob"]
    assert records[0]["details"]["source_address"] == "203.0.113.8"


def test_utf16_export_with_declaration_and_root(tmp_path, capsys):
    path = tmp_path / "e.xml"
    text = f'<?xml version="1.0" encoding="UTF-16"?><Events>{sample.event(1102)}</Events>'
    path.write_text(text, encoding="utf-16")
    assert [r["category"] for r in _run(path, capsys)] == ["log-cleared"]


def test_dayfirst_csv_dates():
    assert tool._time("13/01/2026 10:00:00", True).month == 1
    assert tool._time("13/01/2026 10:00:00", False) is None
