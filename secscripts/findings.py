"""The one finding record shared by the analysis tools, and safe output for it.

Every analysis tool reports ``list[dict]`` findings with the same fields, so
results from one tool can feed another (the super-timeline reads them as-is).
Findings carry text taken from hostile input, so :func:`emit_findings`
neutralises terminal control characters and spreadsheet formulas before
anything reaches the screen or a CSV file.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any, TextIO

from .output import emit

SEVERITIES = ("info", "low", "medium", "high")
FIELDS = ("timestamp", "tool", "severity", "category", "source", "summary", "details")

# C0/C1 controls (including ESC, CR and LF) and the bidirectional overrides
# used to disguise file names and URLs.
_UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]")
_FORMULA_PREFIXES = ("=", "+", "-", "@")


def parse_time(value: str) -> datetime | None:
    """Parse an ISO-8601 string to an aware UTC datetime, or return None.

    A timestamp without an offset is taken to be UTC.
    """
    text = str(value).strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)
    except (ValueError, OverflowError):
        return None


def to_utc(value: datetime | str | None) -> str:
    """Return ``value`` as a UTC ISO-8601 string, or "" if there is no time."""
    if isinstance(value, str):
        value = parse_time(value)
    if value is None:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    try:
        return value.astimezone(UTC).isoformat()
    except (ValueError, OverflowError):
        return ""


def finding(
    tool: str,
    severity: str,
    category: str,
    summary: str,
    *,
    source: str = "",
    timestamp: datetime | str | None = None,
    details: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build one finding record."""
    if severity not in SEVERITIES:
        raise ValueError(f"unknown severity: {severity!r}")
    return {
        "timestamp": to_utc(timestamp),
        "tool": tool,
        "severity": severity,
        "category": category,
        "source": str(source),
        "summary": summary,
        "details": dict(details or {}),
    }


def sanitize_text(value: str) -> str:
    """Replace control and direction-override characters with visible escapes."""
    return _UNSAFE.sub(lambda m: f"\\u{ord(m[0]):04x}", value)


def sanitize_csv(value: str) -> str:
    """Make a cell safe to open in a spreadsheet (no formula evaluation)."""
    value = sanitize_text(value)
    if value.strip() == "-":  # the usual "no value" marker in logs
        return value
    if value.lstrip().startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


def _flatten(record: Mapping[str, Any], clean) -> dict[str, str]:
    flat = {}
    for key in FIELDS:
        value = record.get(key, "")
        if key == "details":
            # json.dumps escapes every non-ASCII and control character.
            value = json.dumps(value, default=str) if value else ""
        flat[key] = clean(str(value))
    return flat


def emit_findings(
    findings: Iterable[Mapping[str, Any]],
    output_format: str = "text",
    *,
    stream: TextIO | None = None,
) -> None:
    """Write findings as json, csv or text with hostile content neutralised."""
    if output_format == "json":
        # An empty list must still be valid JSON; ensure_ascii escapes controls.
        emit(list(findings), "json", stream=stream)
        return
    clean = sanitize_csv if output_format == "csv" else sanitize_text
    emit([_flatten(record, clean) for record in findings], output_format, stream=stream)
