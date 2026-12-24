#!/usr/bin/env python3
"""
Write a phishing and a clean sample email for emailanalyser.

Usage:
    python Tools/EmailAnalyser/make_sample.py samples/

The "attachment" is a few bytes of plain text with a risky-looking name.
"""

import sys
from email.message import EmailMessage
from pathlib import Path


def _message(headers, html, attachment_name):
    message = EmailMessage()
    for name, value in headers:
        message[name] = value
    message.set_content("Please see the message.")
    message.add_alternative(html, subtype="html")
    message.add_attachment(
        b"harmless sample text",
        maintype="application",
        subtype="octet-stream",
        filename=attachment_name,
    )
    return message.as_bytes()


def write(directory):
    directory = Path(directory)
    planted = directory / "phish.eml"
    planted.write_bytes(
        _message(
            [
                ("Received", "from mx.victim.example by inbox; Thu, 01 Jan 2026 10:00:05 +0000"),
                ("Received", "from bad.host by mx.victim.example; Thu, 01 Jan 2026 10:00:00 +0000"),
                ("Authentication-Results", "mx.victim.example; spf=fail; dkim=none; dmarc=fail"),
                ("From", '"billing@paypal.com" <alerts@mail-bad.com>'),
                ("Reply-To", "collect@other-bad.com"),
                ("Return-Path", "<bounce@third-bad.com>"),
                ("To", "user@victim.example"),
                ("Subject", "=HYPERLINK(1) Urgent"),
                ("Date", "Thu, 01 Jan 2026 10:00:00 +0000"),
            ],
            '<a href="http://login.bad-site.com/x">https://www.paypal.com/signin</a>'
            '<a href="http://8.8.4.4/y">view</a>',
            "invoice.pdf.exe",
        )
    )
    clean = directory / "clean.eml"
    clean.write_bytes(
        _message(
            [
                ("Authentication-Results", "mx.victim.example; spf=pass; dkim=pass; dmarc=pass"),
                ("From", "Alice <alice@example.com>"),
                ("Reply-To", "alice@mail.example.com"),
                ("To", "bob@example.com"),
                ("Subject", "Minutes"),
                ("Date", "Thu, 01 Jan 2026 10:00:00 +0000"),
            ],
            '<a href="https://www.example.com/minutes">example.com/minutes</a>',
            "minutes.txt",
        )
    )
    headless = directory / "not_mail.txt"
    headless.write_text("just some text\n", encoding="utf-8")
    empty = directory / "empty.eml"
    empty.write_bytes(b"")
    binary = directory / "binary.eml"
    binary.write_bytes(bytes(range(256)) * 16)
    return {
        "planted": [str(planted)],
        "expected": {
            "auth-fail",
            "sender-mismatch",
            "display-name-spoof",
            "link-mismatch",
            "link-ip",
            "risky-attachment",
        },
        "clean": [str(clean)],
        "bad": [[str(p)] for p in (directory / "missing", empty, binary, headless)],
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_sample.py OUTPUT_DIRECTORY")
    Path(sys.argv[1]).mkdir(parents=True, exist_ok=True)
    write(sys.argv[1])
