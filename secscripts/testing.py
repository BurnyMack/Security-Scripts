"""Test helpers that prove a tool stays offline and leaves its inputs alone."""

from __future__ import annotations

import importlib.util
import socket
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType

from .hashing import sha256_file


class NetworkAccessError(AssertionError):
    """Raised when code under test tries to use the network."""


def _refuse(*_args, **_kwargs):
    raise NetworkAccessError("network access attempted")


@contextmanager
def no_network():
    """Make connecting, sending and name resolution fail for the duration."""
    targets = [
        (socket.socket, "connect"),
        (socket.socket, "connect_ex"),
        (socket.socket, "sendto"),
        (socket, "create_connection"),
        (socket, "getaddrinfo"),
        (socket, "gethostbyname"),
    ]
    saved = [(owner, name, owner.__dict__.get(name)) for owner, name in targets]
    try:
        for owner, name in targets:
            setattr(owner, name, _refuse)
        yield
    finally:
        for owner, name, original in saved:
            if original is None:
                delattr(owner, name)  # was inherited, so remove our override
            else:
                setattr(owner, name, original)


def snapshot(root: str | Path) -> dict[str, str]:
    """Map every file under ``root`` to its SHA-256, to detect any change."""
    root = Path(root)
    return {
        str(path.relative_to(root)): sha256_file(path)
        for path in sorted(root.rglob("*"))
        if path.is_file() and not path.is_symlink()
    }


def load_module(path: str | Path, name: str | None = None) -> ModuleType:
    """Import a standalone script by file path."""
    path = Path(path)
    spec = importlib.util.spec_from_file_location(name or path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def bad_inputs(directory: str | Path) -> dict[str, Path]:
    """Create the standard unusable inputs: missing, empty and binary."""
    directory = Path(directory)
    empty = directory / "bad_empty"
    empty.write_bytes(b"")
    binary = directory / "bad_binary"
    binary.write_bytes(bytes(range(256)) * 16)
    return {"missing": directory / "bad_missing", "empty": empty, "binary": binary}
