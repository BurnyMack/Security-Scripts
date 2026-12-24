"""Tests for the shared tool runner and the offline/read-only test helpers."""

import socket

import pytest

from secscripts import testing
from secscripts.findings import finding
from secscripts.safeio import InputError
from secscripts.tool import build_tool_parser, run


def _run(body, argv=()):
    return run(build_tool_parser("stub", "stub"), body, list(argv))


def test_success_prints_findings(capsys):
    assert _run(lambda a, log: [finding("stub", "low", "c", "hello")]) == 0
    assert "hello" in capsys.readouterr().out


@pytest.mark.parametrize("error", [InputError("x\x1b"), ValueError("x\x1b"), KeyError("k")])
def test_parse_failures_exit_1_without_traceback(capsys, error):
    def body(args, log):
        raise error

    assert _run(body) == 1
    err = capsys.readouterr().err
    assert "Traceback" not in err
    assert "\x1b" not in err


def test_no_network_blocks_then_restores():
    original = socket.create_connection
    with testing.no_network():
        with pytest.raises(testing.NetworkAccessError):
            socket.create_connection(("192.0.2.1", 80))
        with socket.socket() as sock, pytest.raises(testing.NetworkAccessError):
            sock.connect(("192.0.2.1", 80))
    assert socket.create_connection is original
    assert "connect" not in socket.socket.__dict__


def test_snapshot_detects_change(tmp_path):
    (tmp_path / "a").write_text("1")
    before = testing.snapshot(tmp_path)
    (tmp_path / "a").write_text("2")
    assert testing.snapshot(tmp_path) != before
