"""Load a list of records from a JSON or CSV export."""

from __future__ import annotations

import csv
import io
from typing import Any

from .safeio import InputError, parse_json, read_text


def load_records(path, max_bytes) -> list[dict[str, Any]]:
    """Records from a JSON list, a ``{"value": [...]}`` wrapper, or a CSV file."""
    text = read_text(path, max_bytes)
    if text.lstrip().startswith(("[", "{")):
        data = parse_json(text, str(path))
        if isinstance(data, dict):
            data = data.get("value")
        if not isinstance(data, list) or not all(isinstance(r, dict) for r in data):
            raise InputError(f"{path} is not a list of records")
        return data
    csv.field_size_limit(16 * 1024 * 1024)
    try:
        return list(csv.DictReader(io.StringIO(text)))
    except csv.Error as exc:
        raise InputError(f"{path} is not valid CSV: {exc}") from exc
