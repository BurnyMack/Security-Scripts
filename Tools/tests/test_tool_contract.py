"""The acceptance criteria every analysis tool must meet.

A tool takes part by having ``Tools/<Name>/<name>.py`` and a
``make_sample.py`` whose ``write(directory)`` returns:

* ``planted``  argv for a sample with planted findings
* ``expected`` categories that must be reported above ``info``
* ``clean``    argv for a sample that must yield nothing above ``info``
* ``bad``      argv lists that must each exit 1
"""

import csv
import io
import json
from pathlib import Path

import pytest

from secscripts import testing
from secscripts.findings import FIELDS

TOOLS = Path(__file__).resolve().parents[1]
NAMES = sorted(path.parent.name for path in TOOLS.glob("*/make_sample.py"))
_UNSAFE_OUTPUT = ("\x1b", "\x07", "\r\x1b", "\u202e")


def _load(name):
    directory = TOOLS / name
    tool = testing.load_module(directory / f"{name.lower()}.py")
    sample = testing.load_module(directory / "make_sample.py", f"make_sample_{name.lower()}")
    return tool, sample


@pytest.fixture(params=NAMES)
def case(request, tmp_path):
    tool, sample = _load(request.param)
    return tool, sample.write(tmp_path), tmp_path


def _run(tool, argv, capsys, output_format="json"):
    code = tool.main([*argv, "--output-format", output_format, "--quiet"])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


@pytest.mark.parametrize("flag", ["--help", "--version"])
def test_help_and_version(case, capsys, flag):
    tool, _, _ = case
    with pytest.raises(SystemExit) as exit_info:
        tool.main([flag])
    assert exit_info.value.code == 0
    assert capsys.readouterr().out


def test_planted_findings_reported_offline_without_changing_inputs(case, capsys):
    tool, sample, tmp_path = case
    before = testing.snapshot(tmp_path)
    with testing.no_network():
        code, out, err = _run(tool, sample["planted"], capsys)
    assert code == 0, err
    records = json.loads(out)
    assert all(tuple(record) == FIELDS for record in records)
    reported = {r["category"] for r in records if r["severity"] != "info"}
    assert set(sample["expected"]) <= reported
    assert testing.snapshot(tmp_path) == before


def test_clean_sample_has_no_findings(case, capsys):
    tool, sample, _ = case
    with testing.no_network():
        code, out, err = _run(tool, sample["clean"], capsys)
    assert code == 0, err
    assert [r for r in json.loads(out) if r["severity"] != "info"] == []


@pytest.mark.parametrize("output_format", ["csv", "text"])
def test_other_formats_are_safe(case, capsys, output_format):
    tool, sample, _ = case
    code, out, err = _run(tool, sample["planted"], capsys, output_format)
    assert code == 0, err
    assert out
    assert not [ch for ch in _UNSAFE_OUTPUT if ch in out]
    if output_format == "csv":
        for row in csv.DictReader(io.StringIO(out)):
            assert not [v for v in row.values() if v.startswith(("=", "+", "-", "@"))]


def test_bad_input_exits_1_without_traceback(case, capsys):
    tool, sample, _ = case
    assert sample["bad"]
    for argv in sample["bad"]:
        code, _, err = _run(tool, argv, capsys)
        assert code == 1, argv
        assert "Traceback" not in err
