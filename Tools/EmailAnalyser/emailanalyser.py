#!/usr/bin/env python3
"""
Analyse a saved email (.eml) for phishing signs without opening anything in it.

Usage:
    python Tools/EmailAnalyser/emailanalyser.py suspicious.eml
    python Tools/EmailAnalyser/emailanalyser.py suspicious.eml --output-format json

Requirements:
    secscripts (pip install -e .).

Reports the delivery path, SPF/DKIM/DMARC results, sender mismatches, links
(printed defanged) and attachment hashes. Attachments are never written to disk
and links are never fetched. Authentication results are read from the topmost
Authentication-Results header, the one your own mail server added.
"""

import email
import email.header
import email.utils
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from secscripts import indicators  # noqa: E402
from secscripts.findings import finding  # noqa: E402
from secscripts.hashing import sha256_bytes  # noqa: E402
from secscripts.safeio import InputError, read_bytes  # noqa: E402
from secscripts.tool import build_tool_parser, run  # noqa: E402

TOOL = "emailanalyser"
MAX_PARTS = 500
RISKY_EXTENSIONS = frozenset(
    "exe scr com bat cmd js jse vbs vbe wsf hta ps1 msi lnk iso img jar reg dll cpl chm "
    "docm xlsm pptm html htm svg one".split()
)
_AUTH = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
_AUTH_SEVERITY = {"fail": "medium", "softfail": "low", "permerror": "low"}


class _Links(HTMLParser):
    """Collect (href, visible text) for every anchor, form and image source."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("a", "area") and attrs.get("href"):
            self._close()
            self._href = attrs["href"]
        elif tag == "form" and attrs.get("action"):
            self.links.append((attrs["action"], ""))

    def handle_endtag(self, tag):
        if tag == "a":
            self._close()

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def _close(self):
        if self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
        self._href, self._text = None, []

    def close(self):
        super().close()
        self._close()


def _decode(value) -> str:
    """Decode an RFC 2047 header, keeping the raw text if it is malformed."""
    if value is None:
        return ""
    try:
        text = str(email.header.make_header(email.header.decode_header(str(value))))
    except (ValueError, LookupError, email.errors.HeaderParseError):
        text = str(value)
    return " ".join(text.split())


def _address(value):
    name, address = email.utils.parseaddr(value)
    domain = address.rsplit("@", 1)[1].lower().rstrip(".>") if "@" in address else ""
    return name, address, domain


def _related(first: str, second: str) -> bool:
    """True if one host is the other or a subdomain of it."""
    return first == second or first.endswith("." + second) or second.endswith("." + first)


def _date(value: str):
    try:
        return email.utils.parsedate_to_datetime(value.strip())
    except (ValueError, TypeError, IndexError, OverflowError):
        return None


def _header_findings(message, add):
    subject = _decode(message.get("Subject"))
    sent = _date(_decode(message.get("Date")))
    add(
        "info",
        "message",
        subject or "(no subject)",
        timestamp=sent,
        details={k: _decode(message.get(k)) for k in ("From", "To", "Subject", "Message-ID")},
    )

    # Received headers are newest first; report them in delivery order.
    for number, raw in enumerate(reversed(message.get_all("Received", [])), 1):
        hop, _, stamp = _decode(raw).rpartition(";")
        add("info", "received-hop", f"hop {number}: {hop or stamp}", timestamp=_date(stamp))

    results = _decode(message.get("Authentication-Results"))
    for method, result in _AUTH.findall(results):
        method, result = method.upper(), result.lower()
        severity = _AUTH_SEVERITY.get(result, "info")
        category = "auth-fail" if severity != "info" else "auth-result"
        add(severity, category, f"{method} result: {result}")

    name, address, domain = _address(_decode(message.get("From")))
    for header, severity in (("Reply-To", "medium"), ("Return-Path", "low")):
        _, other, other_domain = _address(_decode(message.get(header)))
        if domain and other_domain and not _related(domain, other_domain):
            add(
                severity,
                "sender-mismatch",
                f"{header} domain {indicators.defang(other_domain)} differs from "
                f"From domain {indicators.defang(domain)}",
                details={"from": address, header.lower(): other},
            )
    shown = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", name)
    if shown and domain and not _related(shown[1].lower(), domain):
        add(
            "high",
            "display-name-spoof",
            f"display name shows {indicators.defang(shown[0])} but the sender is "
            f"{indicators.defang(address)}",
        )


def as_browser(href: str) -> str:
    """Normalise a link the way a browser does before following it."""
    href = re.sub(r"[\t\r\n]", "", href.strip())
    if href.startswith(("//", "\\\\")):
        href = "https:" + href
    match = re.match(r"(https?|ftp):[/\\]*", href, re.IGNORECASE)
    if match:
        rest, mark, query = href[match.end() :].partition("?")
        href = f"{match[1].lower()}://{rest.replace(chr(92), '/')}{mark}{query}"
    return href


def _link_findings(links, add):
    seen = set()
    for href, text in links:
        href = as_browser(href)
        if (href, text) in seen:
            continue
        seen.add((href, text))
        host = indicators.url_host(href)
        if not host:
            if href.lower().startswith(("javascript:", "data:", "file:", "vbscript:")):
                add("high", "link-script", f"link uses {href.split(':', 1)[0].lower()}: scheme")
            continue
        safe = indicators.defang(href)
        add("info", "link", safe, details={"url": safe, "text": text[:200]})
        # Visible text that looks like an address but leads somewhere else.
        shown = re.match(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,24})(?=$|[/:?\s])", text, re.I)
        if shown and not _related(shown[1].lower(), host):
            add(
                "high",
                "link-mismatch",
                f"text shows {indicators.defang(shown[1])} but leads to {indicators.defang(host)}",
                details={"url": safe},
            )
        if re.fullmatch(r"[\d.]+|[0-9a-f:]+", host) and indicators.is_public_ip(host):
            add("medium", "link-ip", f"link goes to a bare IP address: {indicators.defang(host)}")


def _attachment_findings(part, filename, add):
    if part.is_multipart():  # an attached message
        data = b"".join(child.as_bytes() for child in part.get_payload())
    else:
        data = part.get_payload(decode=True) or b""
    shown = filename or "(unnamed)"
    digest = sha256_bytes(data)
    details = {
        "filename": shown,
        "size": len(data),
        "sha256": digest,
        "content_type": part.get_content_type(),
    }
    add("info", "attachment", f"{shown} sha256={digest}", details=details)
    suffixes = [s.lower().strip() for s in shown.rstrip(". ").split(".")[1:]]
    if suffixes and suffixes[-1] in RISKY_EXTENSIONS:
        add("high", "risky-attachment", f"{shown} is a .{suffixes[-1]} file", details=details)
    if any(mark in shown for mark in ("/", "\\", "\u202e")) or shown.startswith(".."):
        add("medium", "suspicious-filename", f"deceptive attachment name: {shown}")


def body(args, logger):
    message = email.message_from_bytes(read_bytes(args.path, args.max_bytes))
    expected = ("From", "To", "Subject", "Date", "Received", "Message-ID")
    if not any(message.get(header) for header in expected):
        raise InputError(f"{args.path} does not look like an email (no mail headers)")

    findings = []

    def add(severity, category, summary, **extra):
        findings.append(finding(TOOL, severity, category, summary, source=args.path, **extra))

    _header_findings(message, add)

    links = []
    for number, part in enumerate(message.walk()):
        if number >= MAX_PARTS:
            add("medium", "too-many-parts", f"stopped after {MAX_PARTS} MIME parts")
            break
        filename = _decode(part.get_filename())
        if filename or part.get_content_disposition() == "attachment":
            _attachment_findings(part, filename, add)
        if part.is_multipart() or part.get_content_maintype() != "text":
            continue
        data = part.get_payload(decode=True) or b""
        try:
            text = data.decode(part.get_content_charset() or "utf-8", errors="replace")
        except (LookupError, ValueError):
            text = data.decode("utf-8", errors="replace")
        if part.get_content_subtype() == "html":
            parser = _Links()
            parser.feed(text)
            parser.close()
            links.extend(parser.links)
        else:
            links.extend((url, "") for kind, url in indicators.extract(text) if kind == "url")
    _link_findings(links, add)
    logger.info("%d record(s) from %s", len(findings), args.path)
    return findings


def main(argv=None):
    parser = build_tool_parser("Analyse an email for phishing signs.", TOOL)
    parser.add_argument("path", help="the saved message (.eml)")
    return run(parser, body, argv)


if __name__ == "__main__":
    sys.exit(main())
