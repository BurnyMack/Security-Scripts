#!/usr/bin/env python3
"""
Extract IPs, domains, URLs, email addresses and file hashes from any file.

Usage:
    python Tools/IOCExtract/iocextract.py report.txt phish.eml --defang
    python Tools/IOCExtract/iocextract.py memory.strings --output-format csv

Requirements:
    secscripts (pip install -e .).

Defanged input (hxxp, [.], [at]) is understood. Public indicators are reported
as "low"; private addresses and internal names as "info". Nothing is looked up.
"""

import sys
from collections import Counter
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from secscripts import indicators  # noqa: E402
from secscripts.findings import finding  # noqa: E402
from secscripts.safeio import read_bytes  # noqa: E402
from secscripts.tool import build_tool_parser, run  # noqa: E402

TOOL = "iocextract"


def decode_any(data: bytes) -> str:
    """Text from any file: NUL bytes are dropped so UTF-16 strings still match."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    text = data.decode("utf-8", errors="replace")
    if "\x00" in text:
        # Keep the plain view and add the NUL-stripped one for wide strings.
        wide = data.replace(b"\x00", b"").decode("utf-8", errors="replace")
        return text.replace("\x00", " ") + "\n" + wide
    return text


def _severity(kind: str, value: str) -> str:
    if kind in ("ipv4", "ipv6"):
        return "low" if indicators.is_public_ip(value) else "info"
    if kind == "url":
        return "low" if indicators.is_public_host(indicators.url_host(value)) else "info"
    if kind == "email":
        value = value.rsplit("@", 1)[1]
    if kind in ("domain", "email"):
        return "low" if indicators.is_public_host(value) else "info"
    return "low"


def body(args, logger):
    findings = []
    for name in args.paths:
        data = read_bytes(name, args.max_bytes)
        found: Counter = indicators.extract(decode_any(data))
        logger.info("%d unique indicator(s) in %s", len(found), name)
        for (kind, value), count in sorted(found.items()):
            shown = indicators.defang(value) if args.defang else value
            findings.append(
                finding(
                    TOOL,
                    _severity(kind, value),
                    f"ioc-{kind}",
                    shown,
                    source=name,
                    details={"value": shown, "count": count},
                )
            )
    return findings


def main(argv=None):
    parser = build_tool_parser("Extract indicators of compromise from files.", TOOL)
    parser.add_argument("paths", nargs="+", help="files to search (any type)")
    form = parser.add_mutually_exclusive_group()
    form.add_argument("--defang", action="store_true", help="print indicators defanged")
    form.add_argument(
        "--refang",
        dest="defang",
        action="store_false",
        help="print indicators in their live form (default)",
    )
    return run(parser, body, argv)


if __name__ == "__main__":
    sys.exit(main())
