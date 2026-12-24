"""Tests specific to filetriage (the shared contract is in Tools/tests)."""

import json
from pathlib import Path

from secscripts import testing

tool = testing.load_module(Path(__file__).resolve().parents[1] / "filetriage.py")


def test_entropy_range():
    assert tool.entropy(b"") == 0
    assert tool.entropy(b"a" * 100) == 0
    assert tool.entropy(bytes(range(256))) == 8


def test_entropy_threshold_boundary():
    data = bytes(range(64)) * 32  # exactly 6 bits per byte
    path = Path("blob.bin")
    categories = {f["category"] for f in tool.triage(path, data, 5.99)}
    assert "high-entropy" in categories
    categories = {f["category"] for f in tool.triage(path, data, 6.0)}
    assert "high-entropy" not in categories


def test_utf16_strings_are_matched():
    data = "vssadmin.exe delete shadows".encode("utf-16-le")
    assert "suspicious-strings" in {f["category"] for f in tool.triage(Path("a"), data, 8)}


def test_symlinks_in_directories_are_skipped(tmp_path, capsys):
    outside = tmp_path / "outside"
    outside.write_text("secret")
    directory = tmp_path / "in"
    directory.mkdir()
    (directory / "link").symlink_to(outside)
    assert tool.main([str(directory), "--output-format", "json", "-q"]) == 0
    assert json.loads(capsys.readouterr().out) == []
