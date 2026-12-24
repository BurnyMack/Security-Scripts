"""Tests specific to doccheck: each document type on its own."""

import json
import zipfile
from pathlib import Path

import pytest

from secscripts import testing

_DIR = Path(__file__).resolve().parents[1]
tool = testing.load_module(_DIR / "doccheck.py")
sample = testing.load_module(_DIR / "make_sample.py", "make_sample_doccheck_types")


def _categories(path, capsys):
    assert tool.main([str(path), "--output-format", "json", "-q"]) == 0
    return {r["category"] for r in json.loads(capsys.readouterr().out) if r["severity"] != "info"}


@pytest.mark.parametrize(
    "name,expected",
    [
        ("invoice.docm", {"macro", "embedded-object", "external-relationship"}),
        ("old.doc", {"macro", "embedded-object"}),
        ("statement.pdf", {"pdf-javascript", "pdf-openaction", "pdf-launch"}),
    ],
)
def test_each_type(tmp_path, capsys, name, expected):
    sample.write(tmp_path)
    assert _categories(tmp_path / name, capsys) == expected


def test_zip_bomb_part_is_refused(tmp_path, capsys):
    path = tmp_path / "bomb.docx"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", b" " * (8 * 1024 * 1024))
    assert tool.main([str(path), "-q"]) == 1


def test_pdf_stream_expansion_is_capped(tmp_path, capsys):
    import zlib

    path = tmp_path / "bomb.pdf"
    stream = zlib.compress(b"\0" * 10_000_000)
    sample.pdf(path, (b"1 0 obj stream\n" + stream + b"\nendstream endobj\n") * 3)
    assert tool.main([str(path), "--max-bytes", "100000", "-q"]) == 0
    assert "scan-limit" in capsys.readouterr().out


def test_entity_expansion_in_relationships_is_refused(tmp_path):
    path = tmp_path / "xxe.docx"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("_rels/.rels", '<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>')
    assert tool.main([str(path), "-q"]) == 1
