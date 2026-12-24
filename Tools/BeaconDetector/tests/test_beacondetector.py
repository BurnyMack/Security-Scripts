"""Boundary tests for beacondetector (the shared contract is in Tools/tests)."""

import json
from pathlib import Path

import pytest

from secscripts import pcapbuild as build
from secscripts import testing

_DIR = Path(__file__).resolve().parents[1]
tool = testing.load_module(_DIR / "beacondetector.py")
sample = testing.load_module(_DIR / "make_sample.py", "make_sample_beacon_extra")


def _categories(tmp_path, capsys, frames, *argv):
    path = tmp_path / "c.pcap"
    build.write_pcap(path, frames)
    assert tool.main([str(path), "--output-format", "json", "-q", *argv]) == 0
    return [r["category"] for r in json.loads(capsys.readouterr().out)]


@pytest.mark.parametrize("count,expected", [(10, ["beacon"]), (9, [])])
def test_connection_count_boundary(tmp_path, capsys, count, expected):
    frames = sample.connections([i * 30 for i in range(count)])
    assert _categories(tmp_path, capsys, frames) == expected


@pytest.mark.parametrize("swing,expected", [(2, ["beacon"]), (12, [])])
def test_jitter_boundary(tmp_path, capsys, swing, expected):
    times, now = [], 0
    for i in range(13):
        times.append(now)
        now += 60 + (swing if i % 2 else -swing)  # variation = swing / 60
    assert _categories(tmp_path, capsys, sample.connections(times)) == expected


def test_retransmitted_syns_are_one_connection(tmp_path, capsys):
    frames = [(i * 3, build.tcp("10.0.0.2", 40000, "8.8.4.4", 443)) for i in range(12)]
    assert _categories(tmp_path, capsys, frames) == []


@pytest.mark.parametrize("length,expected", [(50, ["dns-tunnel"]), (49, [])])
def test_label_length_boundary(tmp_path, capsys, length, expected):
    frames = [sample.query(0, "a" * length + ".example.com")]
    assert _categories(tmp_path, capsys, frames) == expected


def test_random_label(tmp_path, capsys):
    frames = [sample.query(0, "abcdefghij0123456789.example.com")]
    assert _categories(tmp_path, capsys, frames) == ["dns-tunnel"]
