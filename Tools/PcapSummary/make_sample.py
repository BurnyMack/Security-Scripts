#!/usr/bin/env python3
"""
Write planted and clean captures for pcapsummary. The packets are synthetic.

Usage:
    python Tools/PcapSummary/make_sample.py samples/
"""

import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from secscripts import pcapbuild as build  # noqa: E402


def write(directory):
    directory = Path(directory)
    ordinary = [
        (0, build.udp("10.0.0.2", 40000, "8.8.8.8", 53, build.dns_query("www.example.com"))),
        (1, build.tcp("10.0.0.2", 40001, "8.8.4.4", 443)),
        (2, build.tcp("10.0.0.2", 40001, "8.8.4.4", 443, 0x18,
                      build.client_hello("www.example.com"))),
        (3, build.tcp("10.0.0.2", 40002, "10.0.0.3", 9000)),  # internal, any port
    ]  # fmt: skip
    clean = directory / "clean.pcap"
    build.write_pcap(clean, ordinary)
    planted = directory / "planted.pcapng"
    build.write_pcapng(
        planted,
        [
            *ordinary,
            (4, build.tcp("10.0.0.2", 40003, "1.1.1.1", 4444)),
            (5, build.tcp("10.0.0.2", 40004, "9.9.9.9", 80, 0x18,
                          b"GET / HTTP/1.1\r\nHost: =bad\x1b.example\r\n\r\n")),
        ],
    )  # fmt: skip
    bad = {
        "empty": b"",
        "binary": bytes(range(256)) * 16,
        "truncated.pcap": clean.read_bytes()[:30],
    }
    for name, content in bad.items():
        (directory / name).write_bytes(content)
    return {
        "planted": [str(planted)],
        "expected": {"unusual-port"},
        "clean": [str(clean)],
        "bad": [[str(directory / name)] for name in [*bad, "missing"]],
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_sample.py OUTPUT_DIRECTORY")
    Path(sys.argv[1]).mkdir(parents=True, exist_ok=True)
    write(sys.argv[1])
