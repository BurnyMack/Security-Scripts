"""Tests specific to supertimeline (the shared contract is in Tools/tests)."""

import json
from pathlib import Path

import pytest

from secscripts import testing

_TOOLS = Path(__file__).resolve().parents[2]
tool = testing.load_module(_TOOLS / "SuperTimeline" / "supertimeline.py")
sample = testing.load_module(
    _TOOLS / "SuperTimeline" / "make_sample.py", "make_sample_timeline_extra"
)


def _run(capsys, *argv, output_format="json"):
    assert tool.main([*argv, "--output-format", output_format, "-q"]) == 0
    return capsys.readouterr().out


def test_sorted_in_utc_across_sources(tmp_path, capsys):
    argv = sample.write(tmp_path)["planted"]
    records = json.loads(_run(capsys, *argv))
    assert [r["category"] for r in records] == [
        "csv",
        "apache",
        "success-after-failures",
        "syslog",
    ]
    assert records[1]["timestamp"] == "2026-01-01T10:00:00+00:00"


def test_since_and_until(tmp_path, capsys):
    argv = sample.write(tmp_path)["planted"]
    out = _run(capsys, *argv, "--since", "2026-01-01T10:00:00", "--until", "2026-01-01T10:05:00")
    assert [r["category"] for r in json.loads(out)] == ["apache", "success-after-failures"]
    assert tool.main([*argv, "--since", "yesterday", "-q"]) == 1


@pytest.mark.parametrize(
    "name,script",
    [("AuthBruteForce", "authbruteforce"), ("WebAttackDetector", "webattackdetector")],
)
@pytest.mark.parametrize("output_format", ["json", "csv"])
def test_reads_other_tools_output(tmp_path, capsys, name, script, output_format):
    other = testing.load_module(_TOOLS / name / f"{script}.py")
    maker = testing.load_module(_TOOLS / name / "make_sample.py", f"make_sample_tl_{script}")
    argv = maker.write(tmp_path)["planted"]
    assert other.main([*argv, "--output-format", output_format, "-q"]) == 0
    saved = tmp_path / f"saved.{output_format}"
    saved.write_text(capsys.readouterr().out)
    records = json.loads(_run(capsys, str(saved)))
    assert records
    assert {r["tool"] for r in records} == {script}
