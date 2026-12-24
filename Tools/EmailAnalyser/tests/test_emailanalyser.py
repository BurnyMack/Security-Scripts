"""Tests specific to emailanalyser (the shared contract is in Tools/tests)."""

import json
from email.message import EmailMessage
from pathlib import Path

from secscripts import testing

tool = testing.load_module(Path(__file__).resolve().parents[1] / "emailanalyser.py")


def _analyse(path, capsys):
    assert tool.main([str(path), "--output-format", "json", "-q"]) == 0
    return json.loads(capsys.readouterr().out)


def test_traversal_attachment_name_is_reported_and_nothing_written(tmp_path, capsys):
    message = EmailMessage()
    message["From"] = "a@example.com"
    message.set_content("hi")
    message.add_attachment(
        b"x", maintype="application", subtype="octet-stream", filename="../../etc/evil.sh"
    )
    path = tmp_path / "m.eml"
    path.write_bytes(message.as_bytes())
    before = testing.snapshot(tmp_path)
    records = _analyse(path, capsys)
    assert "suspicious-filename" in {r["category"] for r in records}
    assert testing.snapshot(tmp_path) == before
    assert not (tmp_path.parent.parent / "etc").exists()


def test_truncated_and_malformed_headers_do_not_crash(tmp_path, capsys):
    path = tmp_path / "m.eml"
    path.write_bytes(
        b"From: =?bogus?q?x\nSubject: =?utf-8?b?////\nDate: nonsense\n"
        b"Content-Type: multipart/mixed; boundary=z\n\n--z\n"
        b"Content-Type: text/html; charset=nope\n\n<a href='http://[bad"
    )
    assert _analyse(path, capsys)


def test_links_are_printed_defanged(tmp_path, capsys):
    path = tmp_path / "m.eml"
    path.write_bytes(b"From: a@example.com\n\nvisit http://bad.example.net/x now\n")
    records = _analyse(path, capsys)
    assert [r["summary"] for r in records if r["category"] == "link"] == [
        "hxxp://bad[.]example[.]net/x"
    ]
