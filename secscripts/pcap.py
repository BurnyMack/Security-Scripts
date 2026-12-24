"""A bounds-checked reader for pcap and pcapng captures (standard library only).

Decodes Ethernet, raw IP, Linux cooked and loopback frames, IPv4/IPv6, TCP and
UDP, plus the three things analysts look for in payloads: DNS names, TLS server
names and HTTP hosts. Malformed packets are skipped and counted, never fatal.
"""

from __future__ import annotations

import ipaddress
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime

from .safeio import InputError

TCP_SYN = 0x02
TCP_ACK = 0x10
_PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
_PCAPNG_SECTION = b"\x0a\x0d\x0d\x0a"


@dataclass(frozen=True)
class Packet:
    time: datetime
    src: str
    dst: str
    proto: str  # "tcp" or "udp"
    sport: int
    dport: int
    flags: int
    payload: bytes
    length: int


@dataclass
class Stats:
    packets: int = 0
    skipped: int = 0
    truncated: bool = False


def _time(seconds: float) -> datetime:
    try:
        return datetime.fromtimestamp(seconds, UTC)
    except (ValueError, OverflowError, OSError):
        return datetime.fromtimestamp(0, UTC)


def _pcap_frames(data, stats):
    order, scale = _PCAP_MAGIC[data[:4]]
    if len(data) < 24:
        raise InputError("capture header is truncated")
    link = struct.unpack_from(order + "I", data, 20)[0] & 0xFFFF
    offset = 24
    while offset < len(data):
        if offset + 16 > len(data):
            stats.truncated = True
            return
        seconds, fraction, captured, original = struct.unpack_from(order + "IIII", data, offset)
        offset += 16
        if captured > len(data) - offset:
            stats.truncated = True
            return
        yield link, seconds + fraction / scale, data[offset : offset + captured], original
        offset += captured


def _pcapng_resolution(options, order):
    """Ticks per second from an interface block's if_tsresol option."""
    offset = 0
    while offset + 4 <= len(options):
        code, size = struct.unpack_from(order + "HH", options, offset)
        if code == 0:
            break
        if code == 9 and size >= 1 and offset + 4 < len(options):
            value = options[offset + 4]
            return 2 ** (value & 0x7F) if value & 0x80 else 10**value
        offset += 4 + ((size + 3) & ~3)
    return 1_000_000


def _pcapng_frames(data, stats):
    order, interfaces, offset = "<", [], 0
    while offset < len(data):
        if offset + 12 > len(data):
            stats.truncated = True
            return
        if data[offset : offset + 4] == _PCAPNG_SECTION:
            order = "<" if data[offset + 8 : offset + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        kind, size = struct.unpack_from(order + "II", data, offset)
        if size < 12 or size % 4 or size > len(data) - offset:
            stats.truncated = True
            return
        body = data[offset + 8 : offset + size - 4]
        offset += size
        if kind == 1 and len(body) >= 8:
            link = struct.unpack_from(order + "H", body)[0]
            interfaces.append((link, _pcapng_resolution(body[8:], order)))
        elif kind == 6 and len(body) >= 20:
            index, high, low, captured, original = struct.unpack_from(order + "IIIII", body)
            if index >= len(interfaces) or captured > len(body) - 20:
                stats.skipped += 1
                continue
            link, scale = interfaces[index]
            yield link, ((high << 32) | low) / scale, body[20 : 20 + captured], original


def _network_layer(link, frame):
    """Return (ethertype, packet) for the supported link types."""
    if link == 1 and len(frame) >= 14:
        kind, offset = int.from_bytes(frame[12:14]), 14
        while kind in (0x8100, 0x88A8) and len(frame) >= offset + 4:
            kind, offset = int.from_bytes(frame[offset + 2 : offset + 4]), offset + 4
        return kind, frame[offset:]
    if link == 113 and len(frame) >= 16:
        return int.from_bytes(frame[14:16]), frame[16:]
    if link in (101, 228, 229) and frame:
        return (0x0800 if frame[0] >> 4 == 4 else 0x86DD), frame
    if link == 0 and len(frame) > 4:
        return (0x0800 if frame[4] >> 4 == 4 else 0x86DD), frame[4:]
    return None, b""


def _ip_layer(kind, data):
    """Return (src, dst, protocol, transport) or None."""
    if kind == 0x0800 and len(data) >= 20:
        header = (data[0] & 0x0F) * 4
        total = int.from_bytes(data[2:4])
        if header < 20 or header > len(data) or int.from_bytes(data[6:8]) & 0x1FFF:
            return None
        end = total if header <= total <= len(data) else len(data)
        source, destination = data[12:16], data[16:20]
        protocol, transport = data[9], data[header:end]
    elif kind == 0x86DD and len(data) >= 40:
        protocol, offset = data[6], 40
        while protocol in (0, 43, 60) and offset + 8 <= len(data):
            protocol, offset = data[offset], offset + (data[offset + 1] + 1) * 8
        source, destination = data[8:24], data[24:40]
        transport = data[offset : 40 + int.from_bytes(data[4:6])]
    else:
        return None
    return (
        str(ipaddress.ip_address(bytes(source))),
        str(ipaddress.ip_address(bytes(destination))),
        protocol,
        transport,
    )


def decode(link: int, seconds: float, frame: bytes, original: int) -> Packet | None:
    """Decode one frame to a TCP or UDP packet, or None."""
    network = _ip_layer(*_network_layer(link, frame))
    if network is None:
        return None
    source, destination, protocol, data = network
    if protocol == 6 and len(data) >= 20:
        header = (data[12] >> 4) * 4
        if header < 20 or header > len(data):
            return None
        name, flags, payload = "tcp", data[13], data[header:]
    elif protocol == 17 and len(data) >= 8:
        name, flags, payload = "udp", 0, data[8:]
    else:
        return None
    sport, dport = struct.unpack_from("!HH", data)
    return Packet(
        _time(seconds), source, destination, name, sport, dport, flags, bytes(payload), original
    )


def read_packets(data: bytes, stats: Stats) -> Iterator[Packet]:
    """Yield the TCP and UDP packets of a capture, updating ``stats``."""
    if data[:4] in _PCAP_MAGIC:
        frames = _pcap_frames(data, stats)
    elif data[:4] == _PCAPNG_SECTION:
        frames = _pcapng_frames(data, stats)
    else:
        raise InputError("not a pcap or pcapng capture")
    seen = 0
    for frame in frames:
        seen += 1
        packet = decode(*frame)
        if packet is None:
            stats.skipped += 1
            continue
        stats.packets += 1
        yield packet
    if not seen:
        raise InputError("capture contains no readable packets")


def _dns_name(data: bytes, offset: int) -> tuple[str, int]:
    """Read a possibly compressed name; return it and the offset after it."""
    labels, after, jumps, length = [], None, 0, 0
    while True:
        size = data[offset]
        if size & 0xC0 == 0xC0:
            after = after or offset + 2
            offset = ((size & 0x3F) << 8) | data[offset + 1]
            jumps += 1
            if jumps > 20:
                raise ValueError("DNS compression loop")
            continue
        offset += 1
        if not size:
            break
        length += size + 1
        if size > 63 or length > 255 or offset + size > len(data):
            raise ValueError("bad DNS label")
        labels.append(data[offset : offset + size].decode("latin-1"))
        offset += size
    return ".".join(labels), after or offset


def parse_dns(payload: bytes) -> tuple[bool, list[str], list[tuple[str, str]]] | None:
    """``(is_response, question names, [(name, address or alias)])`` or None."""
    try:
        flags, questions, answers = struct.unpack_from("!HHH", payload, 2)
        offset, names, records = 12, [], []
        for _ in range(min(questions, 20)):
            name, offset = _dns_name(payload, offset)
            names.append(name.lower())
            offset += 4
        for _ in range(min(answers, 100)):
            name, offset = _dns_name(payload, offset)
            kind, _, _, size = struct.unpack_from("!HHIH", payload, offset)
            offset += 10
            value = payload[offset : offset + size]
            if kind in (1, 28) and size in (4, 16):
                records.append((name.lower(), str(ipaddress.ip_address(bytes(value)))))
            elif kind == 5:
                records.append((name.lower(), _dns_name(payload, offset)[0].lower()))
            offset += size
        return bool(flags & 0x8000), names, records
    except (IndexError, ValueError, struct.error):
        return None


def tls_server_name(payload: bytes) -> str | None:
    """The SNI host name of a TLS ClientHello, or None."""
    if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
        return None
    try:
        offset = 43
        offset += 1 + payload[offset]  # session id
        offset += 2 + int.from_bytes(payload[offset : offset + 2])  # cipher suites
        offset += 1 + payload[offset]  # compression methods
        end = offset + 2 + int.from_bytes(payload[offset : offset + 2])
        offset += 2
        while offset + 4 <= min(end, len(payload)):
            kind, size = struct.unpack_from("!HH", payload, offset)
            offset += 4
            if kind == 0 and size >= 5:
                length = int.from_bytes(payload[offset + 3 : offset + 5])
                name = payload[offset + 5 : offset + 5 + length]
                return name.decode("ascii", "replace").lower() or None
            offset += size
    except (IndexError, struct.error):
        return None
    return None


def http_request(payload: bytes) -> tuple[str, str, str] | None:
    """``(method, host, path)`` of an HTTP request, or None."""
    head = payload[:8192]
    first, _, rest = head.partition(b"\r\n")
    parts = first.split(b" ")
    if len(parts) != 3 or not parts[2].startswith(b"HTTP/") or not parts[0].isalpha():
        return None
    host = b""
    for line in rest.split(b"\r\n"):
        name, _, value = line.partition(b":")
        if name.lower() == b"host":
            host = value.strip()
            break
    method, path = parts[0].decode("ascii", "replace"), parts[1].decode("latin-1")
    return method, host.decode("latin-1").lower(), path
