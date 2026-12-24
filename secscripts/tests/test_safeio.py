"""Tests for bounded loading of hostile input."""

import gzip
import io
import zipfile

import pytest

from secscripts import safeio
from secscripts.safeio import InputError


def test_size_cap(tmp_path):
    path = tmp_path / "big"
    path.write_bytes(b"a" * 11)
    assert safeio.read_bytes(path, 11) == b"a" * 11
    with pytest.raises(InputError):
        safeio.read_bytes(path, 10)


def test_missing_file_and_directory(tmp_path):
    for path in (tmp_path / "nope", tmp_path):
        with pytest.raises(InputError):
            safeio.read_bytes(path)


@pytest.mark.parametrize("data", [b"", b"  \n", b"a\x00b"])
def test_empty_and_binary_are_not_text(data):
    with pytest.raises(InputError):
        safeio.decode_text(data)


def test_utf16_with_bom():
    assert safeio.decode_text("héllo".encode("utf-16")) == "héllo"


def test_doctype_refused():
    bomb = '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>'
    with pytest.raises(InputError):
        safeio.parse_xml(bomb)


def test_xml_with_declaration_and_truncated_xml():
    assert safeio.parse_xml(b'<?xml version="1.0" encoding="UTF-8"?><a/>').tag == "a"
    with pytest.raises(InputError):
        safeio.parse_xml("<a><b>")


def test_deeply_nested_json():
    with pytest.raises(InputError):
        safeio.parse_json("[" * 100000)


def test_zip_bomb_refused():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("bomb", b"\0" * (8 * 1024 * 1024))
        archive.writestr("ok", b"hello")
    with zipfile.ZipFile(buffer) as archive:
        with pytest.raises(InputError):
            safeio.read_zip_member(archive, archive.getinfo("bomb"))
        assert safeio.read_zip_member(archive, archive.getinfo("ok")) == b"hello"


def test_gzip_cap_and_truncation():
    data = gzip.compress(b"a" * 1000)
    assert len(safeio.gunzip(data, 1000)) == 1000
    with pytest.raises(InputError):
        safeio.gunzip(data, 999)
    with pytest.raises(InputError):
        safeio.gunzip(data[:-6])
