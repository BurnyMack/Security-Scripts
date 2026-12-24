#!/usr/bin/env python3
"""
Write planted and clean documents for doccheck.

Usage:
    python Tools/DocCheck/make_sample.py samples/

The "macro" and "script" parts are placeholder bytes. Nothing here can run.
"""

import struct
import sys
import zipfile
import zlib
from pathlib import Path

_RELS = (
    '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/'
    'package/2006/relationships">{}</Relationships>'
)
_TEMPLATE = (
    '<Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
    'relationships/attachedTemplate" Target="http://bad-site.com/t.dotm" TargetMode="External"/>'
)
_END = 0xFFFFFFFE
_FREE = 0xFFFFFFFF


def docx(path, extra):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", "<document>Hello</document>")
        for name, content in extra.items():
            archive.writestr(name, content)


def _entry(name, kind, right=_FREE, child=_FREE, start=0, size=0):
    encoded = name.encode("utf-16-le")
    return struct.pack(
        "<64sHBBIII16sIQQIQ",
        encoded,
        len(encoded) + 2,
        kind,
        1,
        _FREE,
        right,
        child,
        b"",
        0,
        0,
        0,
        start,
        size,
    )


def ole(path, streams):
    """Write a minimal OLE compound file with up to three top-level streams."""
    size = 4096  # at the mini-stream cutoff, so ordinary sectors are used
    fat = [0xFFFFFFFD, _END]
    entries = [_entry("Root Entry", 5, child=1, start=_END)]
    for index, name in enumerate(streams):
        start = len(fat)
        fat += [start + i + 1 for i in range(7)] + [_END]
        right = index + 2 if index + 1 < len(streams) else _FREE
        entries.append(_entry(name, 2, right=right, start=start, size=size))
    header = struct.pack(
        "<8s16sHHHHH6sIIIIIIIII",
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        b"",
        0x3E,
        3,
        0xFFFE,
        9,
        6,
        b"",
        0,
        1,
        1,
        0,
        4096,
        _END,
        0,
        _END,
        0,
    ) + struct.pack("<109I", 0, *[_FREE] * 108)
    table = struct.pack("<128I", *fat, *[_FREE] * (128 - len(fat)))
    directory = b"".join(entries).ljust(512, b"\0")
    Path(path).write_bytes(header + table + directory + b"x" * size * len(streams))


def pdf(path, objects):
    Path(path).write_bytes(b"%PDF-1.7\n" + objects + b"\n%%EOF\n")


def write(directory):
    directory = Path(directory)
    docm = directory / "invoice.docm"
    docx(
        docm,
        {
            "word/vbaProject.bin": b"placeholder",
            "word/embeddings/oleObject1.bin": b"placeholder",
            "word/_rels/settings.xml.rels": _RELS.format(_TEMPLATE),
        },
    )
    legacy = directory / "old.doc"
    ole(legacy, ["WordDocument", "Macros", "ObjectPool"])
    scripted = directory / "statement.pdf"
    hidden = zlib.compress(b"<< /S /J#61vaScript /JS (x) >>")
    pdf(
        scripted,
        b"1 0 obj << /OpenAction 2 0 R >> endobj\n3 0 obj << /S /Launch >> endobj\n"
        b"4 0 obj << /Filter /FlateDecode >>\nstream\n" + hidden + b"\nendstream endobj",
    )
    clean_docx = directory / "clean.docx"
    docx(clean_docx, {"word/_rels/document.xml.rels": _RELS.format("")})
    clean_doc = directory / "clean.doc"
    ole(clean_doc, ["WordDocument", "1Table"])
    clean_pdf = directory / "clean.pdf"
    pdf(clean_pdf, b"1 0 obj << /Type /Catalog >> endobj")

    bad = {
        "empty.docx": b"",
        "binary.doc": bytes(range(256)) * 16,
        "truncated.docm": docm.read_bytes()[:80],
        "truncated.doc": legacy.read_bytes()[:700],
        "notes.txt": b"plain text\n",
    }
    for name, content in bad.items():
        (directory / name).write_bytes(content)
    return {
        "planted": [str(docm), str(legacy), str(scripted)],
        "expected": {
            "macro",
            "embedded-object",
            "external-relationship",
            "pdf-javascript",
            "pdf-openaction",
            "pdf-launch",
        },
        "clean": [str(clean_docx), str(clean_doc), str(clean_pdf)],
        "bad": [[str(directory / name)] for name in [*bad, "missing"]],
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_sample.py OUTPUT_DIRECTORY")
    Path(sys.argv[1]).mkdir(parents=True, exist_ok=True)
    write(sys.argv[1])
