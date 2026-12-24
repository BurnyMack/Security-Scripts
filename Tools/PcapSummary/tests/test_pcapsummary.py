"""Tests specific to pcapsummary (the shared contract is in Tools/tests)."""

import json
from pathlib import Path

from secscripts import testing

_DIR = Path(__file__).resolve().parents[1]
tool = testing.load_module(_DIR / "pcapsummary.py")
sample = testing.load_module(_DIR / "make_sample.py", "make_sample_pcapsummary_extra")


def test_summary_tables(tmp_path, capsys):
    argv = sample.write(tmp_path)["clean"]
    assert tool.main([*argv, "--output-format", "json", "-q"]) == 0
    records = json.loads(capsys.readouterr().out)
    found = {(r["category"], r["summary"]) for r in records}
    assert ("dns-query", "www.example.com") in found
    assert ("tls-sni", "www.example.com") in found
