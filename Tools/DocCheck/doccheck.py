#!/usr/bin/env python3
"""
Check Office and PDF documents for macros and other active content.

Usage:
    python Tools/DocCheck/doccheck.py invoice.docm statement.pdf
    python Tools/DocCheck/doccheck.py old.doc --output-format json

Requirements:
    secscripts (pip install -e .); olefile for legacy .doc/.xls/.ppt files.

Documents are only read: nothing is opened in an application or executed.
"""

import re
import sys
import zipfile
import zlib
from io import BytesIO
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from secscripts import indicators  # noqa: E402
from secscripts.findings import finding  # noqa: E402
from secscripts.safeio import (  # noqa: E402
    InputError,
    inflate,
    parse_xml,
    read_bytes,
    read_zip_member,
)
from secscripts.tool import build_tool_parser, run  # noqa: E402

TOOL = "doccheck"
MAX_MEMBERS = 5000
MAX_STREAMS = 5000
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
PDF_NAMES = (
    ("/JavaScript", "medium", "pdf-javascript", "contains JavaScript"),
    ("/JS", "medium", "pdf-javascript", "contains JavaScript"),
    ("/OpenAction", "medium", "pdf-openaction", "runs an action when opened"),
    ("/AA", "medium", "pdf-openaction", "has automatic actions"),
    ("/Launch", "high", "pdf-launch", "can launch a program or file"),
    ("/EmbeddedFile", "medium", "embedded-object", "carries an embedded file"),
    ("/Encrypt", "info", "encrypted", "is encrypted, so some content cannot be checked"),
)


def check_ooxml(data, add, max_bytes):
    try:
        archive = zipfile.ZipFile(BytesIO(data))
    except (zipfile.BadZipFile, NotImplementedError) as exc:
        raise InputError(f"damaged Office file: {exc}") from exc
    with archive:
        members = archive.infolist()
        if "[Content_Types].xml" not in {m.filename for m in members}:
            raise InputError("a zip archive, but not an Office document")
        if len(members) > MAX_MEMBERS:
            raise InputError(f"more than {MAX_MEMBERS} parts in the document")
        budget = max_bytes
        types = next(m for m in members if m.filename == "[Content_Types].xml")
        if b"vbaProject" in read_zip_member(archive, types, budget):
            add("high", "macro", "declares a VBA macro project")
        for member in members:
            name = member.filename.lower()
            if name.endswith("vbaproject.bin"):
                add("high", "macro", f"contains a VBA macro project ({member.filename})")
            elif "/macrosheets/" in name:
                add("high", "macro", f"contains an Excel 4.0 macro sheet ({member.filename})")
            elif "/embeddings/" in name:
                add("medium", "embedded-object", f"embedded object {member.filename}")
            elif "/activex/" in name and name.endswith(".bin"):
                add("medium", "activex", f"ActiveX control {member.filename}")
            is_body = name.startswith(("word/", "xl/")) and name.endswith(".xml")
            if not (name.endswith(".rels") or is_body):
                continue
            content = read_zip_member(archive, member, budget)
            budget -= len(content)
            if name.endswith(".rels"):
                _check_relationships(content, member.filename, add)
                continue
            # Word joins a field's instruction runs, so "DDE" + "AUTO" is one.
            joined = b"".join(re.findall(rb"<w:instrText[^<>]*>([^<]*)<", content))
            if re.search(rb"^\s*DDE(?:AUTO)?\b|<ddeLink", joined) or re.search(
                rb"\bDDE(?:AUTO)?\b[^<]{0,20}[\"\\ ]|<ddeLink", content
            ):
                add("high", "dde", f"DDE field or link in {member.filename}")


def _check_relationships(content, member, add):
    for node in parse_xml(content, member):
        kind = node.get("Type", "").rsplit("/", 1)[-1]
        if kind == "vbaProject":
            add("high", "macro", f"links a VBA macro project ({node.get('Target', '')})")
        if node.get("TargetMode") != "External":
            continue
        target = indicators.defang(node.get("Target", ""))
        if kind == "hyperlink":
            add("info", "hyperlink", target, target=target)
            continue
        severity = "high" if kind in ("attachedTemplate", "oleObject", "frame") else "medium"
        add(
            severity,
            "external-relationship",
            f"loads external {kind or 'content'} from {target}",
            target=target,
            part=member,
        )


def check_ole(data, add):
    try:
        import olefile
    except ImportError as exc:
        raise InputError("legacy Office files need olefile (pip install olefile)") from exc
    try:
        container = olefile.OleFileIO(data)
        entries = container.listdir(streams=True, storages=True)
        container.close()
    except Exception as exc:  # olefile raises many types on damaged files
        raise InputError(f"damaged legacy Office file: {exc}") from exc
    add("info", "legacy-format", "legacy (OLE) Office file")
    if len(entries) > MAX_STREAMS:
        raise InputError(f"more than {MAX_STREAMS} streams in the document")
    names = {part.lower() for entry in entries for part in entry}
    if names & {"macros", "vba", "_vba_project", "_vba_project_cur"}:
        add("high", "macro", "contains VBA macro streams")
    embedded = names & {"objectpool", "\x01ole10native"}
    if embedded or any(re.fullmatch(r"mbd[0-9a-f]{8}", n) for n in names):
        add("medium", "embedded-object", "contains an embedded OLE object")
    if "encryptedpackage" in names:
        add("info", "encrypted", "is password protected, so content cannot be checked")


def _pdf_streams(data):
    """Yield a view from each ``stream`` keyword to the next ``endstream``.

    Every occurrence is tried on its own, so a decoy in a comment or string
    cannot swallow the real stream that follows it.
    """
    view = memoryview(data)
    end = -1
    for match in re.finditer(rb"stream\r?\n", data):
        start = match.end()
        if end < start:
            end = data.find(b"endstream", start)
            if end < 0:
                end = len(data)
        yield view[start:end]


def check_pdf(data, add, max_bytes):
    views = [data]
    budget = max_bytes
    for stream in _pdf_streams(data):
        if budget <= 0:
            add("medium", "scan-limit", "stopped expanding streams at the size limit")
            break
        try:
            expanded = inflate(stream, budget)
        except zlib.error:
            continue  # not Flate encoded; the raw bytes are already searched
        budget -= len(expanded)
        views.append(expanded)
    # Names may be written with #xx escapes to hide them (/J#61vaScript).
    text = b"\n".join(views)
    text = re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m[1], 16)]), text)

    reported = set()
    for name, severity, category, meaning in PDF_NAMES:
        if re.search(re.escape(name.encode()) + rb"(?![A-Za-z0-9])", text):
            if category not in reported:
                reported.add(category)
                add(severity, category, f"PDF {meaning} ({name})")
    for match in list(re.finditer(rb"/URI\s*\(([^)\r\n]{1,500})\)", text))[:50]:
        url = indicators.defang(match[1].decode("utf-8", "replace"))
        add("info", "hyperlink", url, target=url)
    if b"%%EOF" not in data:
        add("info", "truncated", "PDF has no end marker and may be incomplete")


def check(path, data, max_bytes):
    """Return the findings for one document."""
    findings = []

    def add(severity, category, summary, **details):
        findings.append(finding(TOOL, severity, category, summary, source=path, details=details))

    if data.startswith(b"PK"):
        add("info", "document", "Office Open XML document")
        check_ooxml(data, add, max_bytes)
    elif data.startswith(OLE_MAGIC):
        check_ole(data, add)
    elif b"%PDF-" in data[:1024]:
        add("info", "document", "PDF document")
        check_pdf(data, add, max_bytes)
    else:
        raise InputError(f"{path} is not an Office or PDF document")
    return findings


def body(args, logger):
    findings = []
    for path in args.paths:
        findings.extend(check(path, read_bytes(path, args.max_bytes), args.max_bytes))
    logger.info("%d record(s)", len(findings))
    return findings


def main(argv=None):
    parser = build_tool_parser("Check documents for macros and active content.", TOOL)
    parser.add_argument("paths", nargs="+", help="Office or PDF files")
    return run(parser, body, argv)


if __name__ == "__main__":
    sys.exit(main())
