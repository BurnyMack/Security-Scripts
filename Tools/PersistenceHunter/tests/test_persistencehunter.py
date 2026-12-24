"""Tests specific to persistencehunter (the shared contract is in Tools/tests)."""

import json
from pathlib import Path

from secscripts import testing

_DIR = Path(__file__).resolve().parents[1]
tool = testing.load_module(_DIR / "persistencehunter.py")


def _run(capsys, *argv):
    assert tool.main([*argv, "--output-format", "json", "-q"]) == 0
    return json.loads(capsys.readouterr().out)


def test_symlinks_cannot_escape_the_root(tmp_path, capsys):
    secret = tmp_path / "analyst_cron"
    secret.write_text("* * * * * root /tmp/analyst-only\n")
    root = tmp_path / "image"
    (root / "etc" / "cron.d").mkdir(parents=True)
    (root / "etc" / "cron.d" / "direct").symlink_to(secret)
    (root / "etc" / "cron.daily").symlink_to(tmp_path)  # a directory link
    records = _run(capsys, "--root", str(root))
    assert {r["category"] for r in records} == {"outside-root"}
    assert "analyst-only" not in json.dumps(records)


def test_changed_winlogon_shell_and_hex_value(tmp_path, capsys):
    path = tmp_path / "w.reg"
    hexed = ",".join(f"{b:02x}" for b in "C:\\Temp\\a.exe\0".encode("utf-16-le"))
    path.write_text(
        "Windows Registry Editor Version 5.00\n"
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon]\n"
        '"Shell"="explorer.exe,evil.exe"\n"AutoRestartShell"=dword:00000001\n'
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce]\n"
        f'"x"=hex(2):{hexed}\n'
    )
    records = _run(capsys, "--reg", str(path))
    assert [r["severity"] for r in records] == ["high", "high"]
