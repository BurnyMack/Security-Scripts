#!/usr/bin/env python3
"""
Find periodic callbacks (beacons) and DNS tunnelling in a packet capture.

Usage:
    python Tools/BeaconDetector/beacondetector.py capture.pcap
    python Tools/BeaconDetector/beacondetector.py capture.pcapng --max-jitter 0.3

Requirements:
    secscripts (pip install -e .).

A beacon is many connections between the same pair at near-regular intervals. A
tunnel shows up as very long or random-looking DNS names.
"""

import statistics
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from secscripts import indicators, pcap  # noqa: E402
from secscripts.findings import finding  # noqa: E402
from secscripts.safeio import read_bytes  # noqa: E402
from secscripts.tool import build_tool_parser, positive_int, run  # noqa: E402

TOOL = "beacondetector"
# Periodic by design: DNS, DHCP, NTP, NetBIOS, SSDP, mDNS, LLMNR.
QUIET_UDP_PORTS = {53, 67, 68, 123, 137, 138, 1900, 5353, 5355}
MAX_PAIRS = 100_000
MAX_TIMES = 10_000
MAX_NAMES = 100_000


def intervals(times):
    """``(mean, coefficient of variation)`` of the gaps between sorted times."""
    ordered = sorted(times)
    gaps = [(b - a).total_seconds() for a, b in zip(ordered, ordered[1:], strict=False)]
    mean = statistics.fmean(gaps)
    return mean, (statistics.pstdev(gaps) / mean if mean else float("inf"))


def tunnel_reason(name: str, args) -> str | None:
    """Why a queried name looks like tunnelled data, or None."""
    if name.endswith((".in-addr.arpa", ".ip6.arpa")):
        return None
    if len(name) >= args.name_length:
        return f"name is {len(name)} characters"
    for label in name.split("."):
        if len(label) >= args.label_length:
            return f"label is {len(label)} characters"
        if len(label) >= args.entropy_length:
            bits = indicators.entropy(label.encode("latin-1", "replace"))
            if bits >= args.entropy:
                return f"label looks random ({bits:.1f} bits per character)"
    return None


def body(args, logger):
    stats = pcap.Stats()
    connections = {}  # (src, dst, proto, dport) -> {time of each new connection}
    last_port = {}
    tunnels = {}  # parent domain -> details
    names_seen = 0
    for packet in pcap.read_packets(read_bytes(args.path, args.max_bytes), stats):
        key = (packet.src, packet.dst, packet.proto, packet.dport)
        if packet.proto == "tcp":
            new = packet.flags & pcap.TCP_SYN and not packet.flags & pcap.TCP_ACK
        else:
            new = packet.dport not in QUIET_UDP_PORTS
        # TCP: retransmitted SYNs repeat the source port within a minute. UDP has
        # no handshake, so a new exchange is one that follows a quiet gap.
        previous = last_port.get((key, packet.sport))
        if new and previous:
            gap = (packet.time - previous).total_seconds()
            new = gap >= (60 if packet.proto == "tcp" else max(args.min_interval, 1.0))
        if new and (key in connections or len(connections) < MAX_PAIRS):
            times = connections.setdefault(key, [])
            if len(times) < MAX_TIMES:
                times.append(packet.time)
        opened = packet.proto == "udp" or packet.flags & pcap.TCP_SYN
        if opened and (previous or len(last_port) < MAX_NAMES):
            last_port[key, packet.sport] = packet.time

        if packet.proto == "udp" and packet.dport == 53:
            parsed = pcap.parse_dns(packet.payload)
            if not parsed or parsed[0]:
                continue
            for name in parsed[1]:
                reason = tunnel_reason(name, args)
                if reason and names_seen < MAX_NAMES:
                    names_seen += 1
                    domain = ".".join(name.split(".")[-2:])
                    group = tunnels.setdefault(
                        domain,
                        {"first": packet.time, "names": set(), "client": packet.src,
                         "reason": reason, "example": name},
                    )  # fmt: skip
                    group["names"].add(name)
    logger.info("%d TCP/UDP packets, %d others skipped", stats.packets, stats.skipped)
    if stats.truncated:
        logger.warning("the capture ends part way through a packet")

    findings = []
    for (src, dst, proto, port), times in connections.items():
        if len(times) < args.min_connections:
            continue
        mean, variation = intervals(times)
        if mean >= args.min_interval and variation <= args.max_jitter:
            findings.append(
                finding(
                    TOOL,
                    "high" if indicators.is_public_ip(dst) else "medium",
                    "beacon",
                    f"{src} contacts {dst}:{port}/{proto} every {mean:.0f}s ({len(times)} times)",
                    source=args.path,
                    timestamp=min(times),
                    details={
                        "source_address": src,
                        "destination": dst,
                        "port": port,
                        "connections": len(times),
                        "mean_interval": round(mean, 2),
                        "jitter": round(variation, 3),
                    },
                )
            )
    for domain, group in tunnels.items():
        findings.append(
            finding(
                TOOL,
                "high" if len(group["names"]) >= 10 else "medium",
                "dns-tunnel",
                f"{len(group['names'])} suspicious name(s) under {domain}: {group['reason']}",
                source=args.path,
                timestamp=group["first"],
                details={"client": group["client"], "example": group["example"]},
            )
        )
    return findings


def main(argv=None):
    parser = build_tool_parser("Find beacons and DNS tunnelling in a capture.", TOOL)
    parser.add_argument("path", help="pcap or pcapng file")
    parser.add_argument(
        "--min-connections", type=positive_int, default=10,
        help="connections needed to call something a beacon (default: 10)",
    )  # fmt: skip
    parser.add_argument(
        "--max-jitter", type=float, default=0.1,
        help="largest interval standard deviation / mean (default: 0.1)",
    )  # fmt: skip
    parser.add_argument(
        "--min-interval", type=float, default=1.0,
        help="ignore faster repeats, in seconds (default: 1)",
    )  # fmt: skip
    parser.add_argument(
        "--label-length", type=positive_int, default=50,
        help="DNS label length that is suspicious (default: 50)",
    )  # fmt: skip
    parser.add_argument(
        "--name-length", type=positive_int, default=100,
        help="DNS name length that is suspicious (default: 100)",
    )  # fmt: skip
    parser.add_argument(
        "--entropy", type=float, default=4.0,
        help="bits per character that make a label random-looking (default: 4.0)",
    )  # fmt: skip
    parser.add_argument(
        "--entropy-length", type=positive_int, default=20,
        help="shortest label tested for randomness (default: 20)",
    )  # fmt: skip
    return run(parser, body, argv)


if __name__ == "__main__":
    sys.exit(main())
