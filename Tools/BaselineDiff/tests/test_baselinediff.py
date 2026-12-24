"""Tests specific to baselinediff (the shared contract is in Tools/tests)."""

import json
from pathlib import Path

from secscripts import testing

_DIR = Path(__file__).resolve().parents[1]
tool = testing.load_module(_DIR / "baselinediff.py")


def _image(root):
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/sh\n# comment\n")
    (root / "etc" / "hosts").write_text("127.0.0.1 localhost\n")


def test_snapshot_an_image_then_diff_it(tmp_path, capsys):
    root = tmp_path / "image"
    _image(root)
    base = tmp_path / "base.json"
    before = testing.snapshot(root)
    with testing.no_network():
        assert tool.main(["snapshot", "--root", str(root), "-o", str(base), "-q"]) == 0
    assert testing.snapshot(root) == before
    capsys.readouterr()
    (root / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/sh\neve:x:0:0::/:/bin/sh\n")
    assert tool.main(["diff", str(base), "--root", str(root), "--output-format", "json"]) == 0
    records = json.loads(capsys.readouterr().out)
    changed = {r["category"] for r in records if r["severity"] != "info"}
    assert changed == {"user-added", "file-changed"}


def test_existing_snapshot_is_not_overwritten(tmp_path):
    root = tmp_path / "image"
    _image(root)
    target = tmp_path / "base.json"
    target.write_text("keep me")
    argv = ["snapshot", "--root", str(root), "-o", str(target), "-q"]
    assert tool.main(argv) == 1
    assert target.read_text() == "keep me"
    assert tool.main([*argv, "--force"]) == 0


def test_live_command_parsers():
    assert tool.parse_ss("tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n") == ["tcp 0.0.0.0:22"]
    netstat = "tcp4 0 0 *.22 *.* LISTEN\ntcp4 0 0 10.0.0.1.5 1.1.1.1.443 ESTABLISHED\n"
    assert tool.parse_netstat(netstat) == ["tcp4 *.22"]
    assert tool.parse_systemctl("ssh.service enabled enabled\n") == ["ssh.service"]
    listing = "PID\tStatus\tLabel\n1\t0\tcom.apple.a\n2\t0\tapplication.x.1\n"
    assert tool.parse_launchctl(listing) == ["com.apple.a"]
    assert tool.parse_dscl("alice   501\n") == {"alice": {"uid": "501"}}


def test_commands_come_only_from_system_directories(tmp_path, monkeypatch):
    fake = tmp_path / "ss"
    fake.write_text("#!/bin/sh\necho hijacked\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert "hijacked" not in (tool.run_command("ss", "-H", "-lntu") or "")


def test_blocked_command_is_not_recorded_as_empty(monkeypatch):
    monkeypatch.setattr(tool, "run_command", lambda *argv: "")
    data = tool.snapshot(None)
    assert data["services"] is None
    assert data["ports"] is None
