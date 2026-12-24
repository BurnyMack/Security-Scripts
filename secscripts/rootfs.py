"""Read files under a chosen root (a live system or a mounted image) safely."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from pathlib import Path


def resolve_under(root: Path, path: Path) -> Path | None:
    """The real path of ``path`` if it stays inside ``root``, else None.

    A symlink in a mounted image may point at the analyst's own files; those
    must never be read as if they were evidence.
    """
    try:
        real, base = path.resolve(), root.resolve()
    except (OSError, RuntimeError):  # RuntimeError: symlink loop
        return None
    return real if real == base or base in real.parents else None


def matches(root: Path, patterns: Sequence[str]) -> Iterator[tuple[str, Path | None]]:
    """Yield ``(name, real path or None)`` for files matching glob patterns.

    ``None`` marks a match that leads outside the root. Unreadable directories
    are passed over.
    """
    seen = set()
    for pattern in patterns:
        try:
            found = sorted(root.glob(pattern))
        except OSError:
            continue
        for path in found:
            name = "/" + path.relative_to(root).as_posix()
            if name in seen:
                continue
            seen.add(name)
            try:
                real = resolve_under(root, path)
                if real is None:
                    yield name, None
                elif real.is_file():
                    yield name, real
            except OSError:
                continue
