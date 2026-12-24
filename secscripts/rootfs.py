"""Read files under a chosen root (a live system or a mounted image) safely."""

from __future__ import annotations

import os
from collections.abc import Iterator, Sequence
from fnmatch import fnmatchcase
from pathlib import Path

MAX_LINKS = 40


def resolve_under(root: Path, relative: str) -> Path | None:
    """Resolve ``relative`` as if ``root`` were ``/``, or None.

    Symlinks are followed the way the imaged system would follow them: an
    absolute target starts again at the root and ".." cannot climb above it, so
    the analyst's own files are never read as evidence. None means the target
    does not exist inside the root, or the links loop.
    """
    pending = [p for p in relative.split("/") if p]
    done: list[str] = []
    links = 0
    while pending:
        part = pending.pop(0)
        if part == ".":
            continue
        if part == "..":
            if done:
                done.pop()
            continue
        path = root.joinpath(*done, part)
        try:
            if path.is_symlink():
                links += 1
                if links > MAX_LINKS:
                    return None
                target = os.readlink(path)
                if target.startswith("/"):
                    done = []
                pending[:0] = [p for p in target.split("/") if p]
                continue
            if not path.exists():
                return None
        except OSError:
            return None
        done.append(part)
    return root.joinpath(*done)


def _names(root: Path, parts: list[str], prefix: str = "") -> Iterator[str]:
    """Names under ``root`` matching the pattern, following links inside it."""
    part, rest = parts[0], parts[1:]
    if "*" in part:
        directory = resolve_under(root, prefix)
        try:
            entries = sorted(os.listdir(directory)) if directory else []
        except OSError:
            return
        found = [e for e in entries if fnmatchcase(e, part)]
    else:
        found = [part]
    for entry in found:
        name = f"{prefix}/{entry}"
        if rest:
            yield from _names(root, rest, name)
        else:
            yield name


def matches(root: Path, patterns: Sequence[str]) -> Iterator[tuple[str, Path | None]]:
    """Yield ``(name, real path or None)`` for files matching glob patterns.

    ``None`` marks a symlink whose target is not inside the root. Unreadable
    directories are passed over.
    """
    seen = set()
    for pattern in patterns:
        for name in _names(root, pattern.split("/")):
            if name in seen:
                continue
            seen.add(name)
            real = resolve_under(root, name)
            try:
                if real is None:
                    if _is_link(root, name):
                        yield name, None
                elif real.is_file():
                    yield name, real
            except OSError:
                continue


def _is_link(root: Path, name: str) -> bool:
    parent, _, leaf = name.rpartition("/")
    directory = resolve_under(root, parent)
    try:
        return directory is not None and (directory / leaf).is_symlink()
    except OSError:
        return False
