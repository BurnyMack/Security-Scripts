"""Tests specific to m365mailboxrules (the shared contract is in Tools/tests)."""

import json
from pathlib import Path

from secscripts import testing

_DIR = Path(__file__).resolve().parents[1]
tool = testing.load_module(_DIR / "m365mailboxrules.py")
sample = testing.load_module(_DIR / "make_sample.py", "make_sample_rules_extra")


def _run(tmp_path, capsys, events, *argv):
    path = tmp_path / "a.json"
    path.write_text(json.dumps(events))
    assert tool.main([str(path), "--output-format", "json", "-q", *argv]) == 0
    return [r["category"] for r in json.loads(capsys.readouterr().out)]


def test_internal_domain_flag(tmp_path, capsys):
    events = [sample.event("New-InboxRule", Name="x", ForwardTo="b@partner.example.org")]
    assert _run(tmp_path, capsys, events) == ["external-forwarding"]
    flags = ("--internal-domain", "partner.example.org")
    assert _run(tmp_path, capsys, events, *flags) == []


def test_client_side_rule_actions(tmp_path, capsys):
    record = sample.event("UpdateInboxRules")
    record["OperationProperties"] = [
        {"Name": "RuleName", "Value": "ok"},
        {"Name": "RuleActions", "Value": '[{"ActionType":"Forward","To":"x@evil.example.net"}]'},
    ]
    assert _run(tmp_path, capsys, [record]) == ["external-forwarding"]
