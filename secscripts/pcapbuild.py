"""Build small synthetic captures for samples and tests. Nothing is sent."""

from __future__ import annotations

import ipaddress
import struct
from pathlib import Path

START = 1767261600  # 2026-01-01T10:00:00Z


def _frame(src: str, dst: str, protocol: int, transport: bytes) -> bytes:
    source, destination = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    if source.version == 4:
        header = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(transport),
            0,
            0,
            64,
            protocol,
            0,
            source.packed,
            destination.packed,
        )
        kind = 0x0800
    else:
        header = struct.pack(
            "!IHBB16s16s",
            0x60000000,
            len(transport),
            protocol,
            64,
            source.packed,
            destination.packed,
        )
        kind = 0x86DD
    return bytes(12) + struct.pack("!H", kind) + header + transport


def tcp(src, sport, dst, dport, flags=0x02, payload=b""):
    header = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 0x50, flags, 8192, 0, 0)
    return _frame(src, dst, 6, header + payload)


def udp(src, sport, dst, dport, payload=b""):
    return _frame(src, dst, 17, struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload)


def _name(text: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode("latin-1") for p in text.split(".")) + b"\0"


def dns_query(name: str) -> bytes:
    return struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + _name(name) + struct.pack("!HH", 1, 1)


def dns_response(name: str, address: str) -> bytes:
    packed = ipaddress.ip_address(address).packed
    header = struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0) + _name(name) + struct.pack("!HH", 1, 1)
    return header + struct.pack("!HHHIH", 0xC00C, 1, 1, 60, len(packed)) + packed


def client_hello(server_name: str) -> bytes:
    name = server_name.encode("ascii")
    sni = struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
    extensions = struct.pack("!HH", 0, len(sni)) + sni
    hello = (
        b"\x03\x03"
        + bytes(32)
        + b"\0"
        + struct.pack("!HH", 2, 0x1301)
        + b"\x01\0"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + len(hello).to_bytes(3) + hello
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def write_pcap(path: str | Path, frames: list[tuple[float, bytes]]) -> None:
    """Write ``(seconds after START, frame)`` pairs as a classic pcap file."""
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    for offset, frame in frames:
        when = START + offset
        micros = int(round((when - int(when)) * 1_000_000)) % 1_000_000
        out.append(struct.pack("<IIII", int(when), micros, len(frame), len(frame)) + frame)
    Path(path).write_bytes(b"".join(out))


def write_pcapng(path: str | Path, frames: list[tuple[float, bytes]]) -> None:
    """The same, as pcapng."""

    def block(kind: int, body: bytes) -> bytes:
        body += b"\0" * (-len(body) % 4)
        size = len(body) + 12
        return struct.pack("<II", kind, size) + body + struct.pack("<I", size)

    out = [block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))]
    out.append(block(1, struct.pack("<HHI", 1, 0, 65535)))
    for offset, frame in frames:
        ticks = int((START + offset) * 1_000_000)
        head = struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(frame), len(frame))
        out.append(block(6, head + frame))
    Path(path).write_bytes(b"".join(out))
