"""Tests specific to cloudtrailanalyser (the shared contract is in Tools/tests)."""

import json
from pathlib import Path

import pytest

from secscripts import testing

_DIR = Path(__file__).resolve().parents[1]
tool = testing.load_module(_DIR / "cloudtrailanalyser.py")
sample = testing.load_module(_DIR / "make_sample.py", "make_sample_cloudtrail_extra")


def _run(tmp_path, capsys, document):
    path = tmp_path / "t.json"
    path.write_text(json.dumps(document))
    assert tool.main([str(path), "--output-format", "json", "-q"]) == 0
    return [r["category"] for r in json.loads(capsys.readouterr().out)]


@pytest.mark.parametrize("count,expected", [(10, ["access-denied-burst"]), (9, [])])
def test_denied_boundary(tmp_path, capsys, count, expected):
    records = [sample.event("X", i, error="AccessDenied") for i in range(count)]
    assert _run(tmp_path, capsys, {"Records": records}) == expected


def test_lookup_events_output(tmp_path, capsys):
    document = {"Events": [{"CloudTrailEvent": json.dumps(sample.event("DeleteTrail"))}]}
    assert _run(tmp_path, capsys, document) == ["logging-changed"]


def test_aws_service_using_root_is_ignored(tmp_path, capsys):
    record = sample.event("Decrypt", kind="Root")
    record["userIdentity"]["invokedBy"] = "s3.amazonaws.com"
    assert _run(tmp_path, capsys, {"Records": [record]}) == []
