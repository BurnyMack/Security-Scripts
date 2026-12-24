"""Tests specific to webattackdetector (the shared contract is in Tools/tests)."""

import json
from pathlib import Path

import pytest

from secscripts import testing

_DIR = Path(__file__).resolve().parents[1]
tool = testing.load_module(_DIR / "webattackdetector.py")
sample = testing.load_module(_DIR / "make_sample.py", "make_sample_web_extra")


def test_iis_sample(tmp_path, capsys):
    sample.write(tmp_path)
    assert tool.main([str(tmp_path / "u_ex.log"), "--output-format", "json", "-q"]) == 0
    records = json.loads(capsys.readouterr().out)
    assert {r["category"] for r in records} == {"sql-injection", "scanner"}
    assert records[0]["timestamp"] == "2026-01-01T10:00:00+00:00"


@pytest.mark.parametrize("url", ["/docs/union/selection", "/a/../b", "/cmd.html", "/shop?id=7"])
def test_ordinary_urls_do_not_match(url):
    assert not list(tool.categories(url, "Mozilla/5.0"))


@pytest.mark.parametrize("text", ["'" + " " * 100_000, "union" + "/" * 100_000, "../" * 30_000])
def test_hostile_urls_finish(text):
    list(tool.categories(text, ""))
