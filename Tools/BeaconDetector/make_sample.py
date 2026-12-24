#!/usr/bin/env python3
"""
Write planted and clean captures for beacondetector. The packets are synthetic.

Usage:
    python Tools/BeaconDetector/make_sample.py samples/
"""

import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from secscripts import pcapbuild as build  # noqa: E402


def connections(times, port=443, dst="8.8.4.4"):
    return [(t, build.tcp("10.0.0.2", 40000 + i, dst, port)) for i, t in enumerate(times)]


def query(second, name):
    return (second, build.udp("10.0.0.2", 50000, "10.0.0.1", 53, build.dns_query(name)))


def write(directory):
    directory = Path(directory)
    planted = directory / "planted.pcap"
    label = "mzxw6ytboi4dq2lkorxw4zlsfzrw63jaonxw2zjanrxw4zzamrqxiyjnnfxgc3tz"[:55]
    build.write_pcap(
        planted,
        [
            *connections([i * 60 for i in range(12)]),
            *[query(1 + i, f"{i}{label}.=t\x1b.bad.example") for i in range(3)],
        ],
    )
    clean = directory / "clean.pcap"
    build.write_pcap(
        clean,
        [
            *connections([0, 3, 40, 41, 100, 400, 420, 900, 901, 1500, 1600]),
            query(1, "www.example.com"),
            query(2, "4.4.8.8.in-addr.arpa"),
        ],
    )
    bad = {
        "empty": b"",
        "binary": bytes(range(256)) * 16,
        "truncated.pcap": clean.read_bytes()[:30],
    }
    for name, content in bad.items():
        (directory / name).write_bytes(content)
    return {
        "planted": [str(planted)],
        "expected": {"beacon", "dns-tunnel"},
        "clean": [str(clean)],
        "bad": [[str(directory / name)] for name in [*bad, "missing"]],
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_sample.py OUTPUT_DIRECTORY")
    Path(sys.argv[1]).mkdir(parents=True, exist_ok=True)
    write(sys.argv[1])
