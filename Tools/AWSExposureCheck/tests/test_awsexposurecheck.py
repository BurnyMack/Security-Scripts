"""Tests specific to awsexposurecheck (the shared contract is in Tools/tests)."""

import base64
import json
from pathlib import Path

import pytest

from secscripts import testing

_DIR = Path(__file__).resolve().parents[1]
tool = testing.load_module(_DIR / "awsexposurecheck.py")
sample = testing.load_module(_DIR / "make_sample.py", "make_sample_exposure_extra")


def _run(tmp_path, capsys, name, document):
    (tmp_path / name).write_text(json.dumps(document))
    argv = [str(tmp_path), "--as-of", "2026-04-01T00:00:00Z", "--output-format", "json", "-q"]
    assert tool.main(argv) == 0
    return [r for r in json.loads(capsys.readouterr().out) if r["severity"] != "info"]


def test_base64_credential_report(tmp_path, capsys):
    report = sample.HEADER + "bob,true,false,false,N/A,false,N/A\n"
    content = base64.b64encode(report.encode()).decode()
    records = _run(tmp_path, capsys, "r.json", {"Content": content})
    assert [r["category"] for r in records] == ["no-mfa"]


@pytest.mark.parametrize("created,count", [("2025-12-31", 1), ("2026-01-02", 0)])
def test_key_age_boundary(tmp_path, capsys, created, count):
    key = {"UserName": "a", "Status": "Active", "CreateDate": f"{created}T00:00:00Z"}
    assert len(_run(tmp_path, capsys, "k.json", {"AccessKeyMetadata": [key]})) == count


@pytest.mark.parametrize("condition,severity", [(None, "high"), ({"x": "y"}, "low")])
def test_bucket_policy(tmp_path, capsys, condition, severity):
    statement = {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "s3:GetObject"}
    if condition:
        statement["Condition"] = condition
    policy = json.dumps({"Statement": [statement]})
    records = _run(tmp_path, capsys, "p.json", {"Policy": policy})
    assert [r["severity"] for r in records] == [severity]
