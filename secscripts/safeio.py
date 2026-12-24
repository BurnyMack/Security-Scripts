"""Bounded, read-only loading of hostile input files.

Everything the analysis tools read goes through here: sizes are capped, zip and
gzip members are limited by size and ratio, XML with a DTD is refused, and every
failure surfaces as :class:`InputError` so a tool can report it and exit 1.
"""

from __future__ import annotations

import gzip
import json
import os
import zipfile
import zlib
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

DEFAULT_MAX_BYTES = 256 * 1024 * 1024
MAX_RATIO = 200
# Longer than any server or daemon writes; such lines are reported, not parsed.
MAX_LINE = 1024 * 1024
_RATIO_FLOOR = 1024 * 1024  # small members may compress extremely well


class InputError(Exception):
    """The input is missing, too large, or cannot be parsed."""


def read_bytes(path: str | os.PathLike[str], max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
    """Return the content of a regular file no larger than ``max_bytes``."""
    p = Path(path)
    if not p.is_file():
        raise InputError(f"no such file: {p}")
    try:
        with open(p, "rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise InputError(f"could not read {p}: {exc}") from exc
    if len(data) > max_bytes:
        raise InputError(f"{p} is larger than {max_bytes} bytes (see --max-bytes)")
    return data


def decode_text(data: bytes, name: str = "input") -> str:
    """Decode UTF-8 or BOM-marked UTF-16 text, refusing binary and empty data."""
    if not data.strip():
        raise InputError(f"{name} is empty")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", errors="replace")
    else:
        text = data.decode("utf-8-sig", errors="replace")
    if "\x00" in text:
        raise InputError(f"{name} looks binary, not text")
    return text


def read_text(path: str | os.PathLike[str], max_bytes: int = DEFAULT_MAX_BYTES) -> str:
    """Read a text file (see :func:`decode_text`)."""
    return decode_text(read_bytes(path, max_bytes), str(path))


def parse_json(text: str, name: str = "input") -> Any:
    """Parse JSON, turning every failure into :class:`InputError`."""
    try:
        return json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise InputError(f"{name} is not valid JSON: {exc}") from exc


def load_json(path: str | os.PathLike[str], max_bytes: int = DEFAULT_MAX_BYTES) -> Any:
    """Read and parse a JSON file."""
    return parse_json(read_text(path, max_bytes), str(path))


def parse_xml(data: str | bytes, name: str = "input") -> ElementTree.Element:
    """Parse XML that has no DTD (so no entity expansion or external entities)."""
    if isinstance(data, bytes):
        data = decode_text(data, name)
    if "<!DOCTYPE" in data or "<!ENTITY" in data:
        raise InputError(f"{name} declares a DTD, which is refused")
    try:
        # An encoding declaration is rejected for str input, so hand over bytes.
        if data.lstrip().startswith("<?xml"):
            data = data.lstrip().split("?>", 1)[-1]
        return ElementTree.fromstring(data)
    except (ElementTree.ParseError, ValueError, LookupError) as exc:
        raise InputError(f"{name} is not valid XML: {exc}") from exc


def gunzip(data: bytes, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
    """Decompress gzip data, stopping once it exceeds ``max_bytes``."""
    import io

    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as handle:
            out = handle.read(max_bytes + 1)
    except (OSError, EOFError, zlib.error) as exc:
        raise InputError(f"invalid gzip data: {exc}") from exc
    if len(out) > max_bytes:
        raise InputError("decompressed data exceeds the size limit (see --max-bytes)")
    return out


def inflate(data: bytes, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
    """Decompress a zlib stream, returning at most ``max_bytes``."""
    return zlib.decompressobj().decompress(data, max_bytes)


def read_zip_member(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, max_bytes: int = DEFAULT_MAX_BYTES
) -> bytes:
    """Read one zip member into memory, refusing oversized or bomb-like ones."""
    ratio = info.file_size / max(info.compress_size, 1)
    if info.file_size > max_bytes or (info.file_size > _RATIO_FLOOR and ratio > MAX_RATIO):
        raise InputError(f"zip member {info.filename!r} is too large to expand safely")
    try:
        with archive.open(info) as handle:
            data = handle.read(max_bytes + 1)
    except (
        zipfile.BadZipFile,
        zlib.error,
        OSError,
        EOFError,
        RuntimeError,  # encrypted member
        NotImplementedError,  # unsupported compression
    ) as exc:
        raise InputError(f"could not read zip member {info.filename!r}: {exc}") from exc
    if len(data) > max_bytes:
        raise InputError(f"zip member {info.filename!r} is too large to expand safely")
    return data
