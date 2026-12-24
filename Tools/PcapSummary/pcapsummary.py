#!/usr/bin/env python3
"""
Summarise a capture: talkers, DNS, HTTP hosts, TLS server names, odd ports.

Usage:
    python Tools/PcapSummary/pcapsummary.py capture.pcap
    python Tools/PcapSummary/pcapsummary.py capture.pcapng --top 25 --output-format csv

Requirements:
    secscripts (pip install -e .).

Reads pcap and pcapng without third-party libraries. Summary rows are "info";
connections to unexpected ports are findings.
"""

import sys
from collections import Counter
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from secscripts import indicators, pcap  # noqa: E402
from secscripts.findings import finding  # noqa: E402
from secscripts.safeio import read_bytes  # noqa: E402
from secscripts.tool import build_tool_parser, positive_int, run  # noqa: E402

TOOL = "pcapsummary"
COMMON_PORTS = {20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 993, 995, 8080, 8443}
BACKDOOR_PORTS = {1337, 4444, 5555, 6666, 31337}
MAX_TRACKED = 200_000


def _count(counter, key, amount=1):
    """Count without letting a hostile capture grow the table without limit."""
    if key in counter or len(counter) < MAX_TRACKED:
        counter[key] += amount


def body(args, logger):
    stats = pcap.Stats()
    talkers, queries, hosts, names = Counter(), Counter(), Counter(), Counter()
    odd = {}
    for packet in pcap.read_packets(read_bytes(args.path, args.max_bytes), stats):
        _count(talkers, (packet.src, packet.dst), packet.length)
        if packet.proto == "udp" and packet.dport == 53:
            parsed = pcap.parse_dns(packet.payload)
            if parsed and not parsed[0]:
                for name in parsed[1]:
                    _count(queries, name)
        elif packet.proto == "tcp":
            if name := pcap.tls_server_name(packet.payload):
                _count(names, name)
            elif request := pcap.http_request(packet.payload):
                _count(hosts, request[1] or packet.dst)
            opening = packet.flags & pcap.TCP_SYN and not packet.flags & pcap.TCP_ACK
            unusual = packet.dport in BACKDOOR_PORTS or (
                packet.dport not in COMMON_PORTS and indicators.is_public_ip(packet.dst)
            )
            key = (packet.src, packet.dst, packet.dport)
            if opening and unusual and (key in odd or len(odd) < MAX_TRACKED):
                odd.setdefault(key, [packet.time, 0])[1] += 1

    logger.info("%d TCP/UDP packets, %d others skipped", stats.packets, stats.skipped)
    if stats.truncated:
        logger.warning("the capture ends part way through a packet")

    def add(severity, category, summary, timestamp=None, **details):
        return finding(
            TOOL, severity, category, summary, source=args.path,
            timestamp=timestamp, details=details,
        )  # fmt: skip

    findings = [
        add(
            "medium",
            "unusual-port",
            f"{src} connected to {dst} on port {port}",
            when,
            source_address=src,
            destination=dst,
            port=port,
            attempts=attempts,
        )
        for (src, dst, port), (when, attempts) in odd.items()
    ]
    for (src, dst), size in talkers.most_common(args.top):
        findings.append(add("info", "talker", f"{src} -> {dst}: {size} bytes", bytes=size))
    for category, counter in (("dns-query", queries), ("http-host", hosts), ("tls-sni", names)):
        for name, count in counter.most_common(args.top):
            findings.append(add("info", category, name, count=count))
    return findings


def main(argv=None):
    parser = build_tool_parser("Summarise a packet capture.", TOOL)
    parser.add_argument("path", help="pcap or pcapng file")
    parser.add_argument(
        "--top", type=positive_int, default=10, help="rows per summary table (default: 10)"
    )
    return run(parser, body, argv)


if __name__ == "__main__":
    sys.exit(main())
