"""Tests for the capture reader, including truncated and malformed input."""

import random

import pytest

from secscripts import pcap
from secscripts import pcapbuild as build
from secscripts.safeio import InputError

FRAMES = [
    (0, build.udp("10.0.0.1", 5000, "8.8.8.8", 53, build.dns_query("a.example.com"))),
    (1, build.tcp("10.0.0.1", 5001, "8.8.4.4", 443, 0x18, build.client_hello("b.example.com"))),
    (2, build.tcp("2001:db8::1", 5002, "2001:db8::2", 80, 0x18,
                  b"GET /x HTTP/1.1\r\nHost: c.example.com\r\n\r\n")),
]  # fmt: skip


def _read(data):
    stats = pcap.Stats()
    return list(pcap.read_packets(data, stats)), stats


@pytest.mark.parametrize("writer", [build.write_pcap, build.write_pcapng])
def test_both_formats(tmp_path, writer):
    path = tmp_path / "c"
    writer(path, FRAMES)
    packets, stats = _read(path.read_bytes())
    assert stats.packets == 3 and not stats.truncated
    assert packets[0].time.isoformat() == "2026-01-01T10:00:00+00:00"
    assert pcap.parse_dns(packets[0].payload)[1] == ["a.example.com"]
    assert pcap.tls_server_name(packets[1].payload) == "b.example.com"
    assert pcap.http_request(packets[2].payload) == ("GET", "c.example.com", "/x")
    assert packets[2].src == "2001:db8::1"


def test_dns_answer_with_compressed_name():
    is_response, names, records = pcap.parse_dns(build.dns_response("x.example.com", "1.2.3.4"))
    assert is_response and names == ["x.example.com"]
    assert records == [("x.example.com", "1.2.3.4")]


def test_dns_compression_loop_is_rejected():
    assert pcap.parse_dns(b"\0\1\x01\0\0\x01\0\0\0\0\0\0\xc0\x0c\0\x01\0\x01") is None


def test_truncated_capture_keeps_whole_packets(tmp_path):
    path = tmp_path / "c"
    build.write_pcap(path, FRAMES)
    packets, stats = _read(path.read_bytes()[:-5])
    assert len(packets) == 2 and stats.truncated


@pytest.mark.parametrize("data", [b"", b"junk", b"\xd4\xc3\xb2\xa1" + bytes(5)])
def test_unusable_captures(data):
    with pytest.raises(InputError):
        _read(data)


@pytest.mark.parametrize("writer", [build.write_pcap, build.write_pcapng])
def test_random_corruption_never_raises_anything_else(tmp_path, writer):
    path = tmp_path / "c"
    writer(path, FRAMES)
    original = path.read_bytes()
    rng = random.Random(1)
    for _ in range(2000):
        data = bytearray(original)
        for _ in range(rng.randint(1, 8)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        data = bytes(data[: rng.randint(0, len(data))])
        try:
            packets, _ = _read(data)
        except InputError:
            continue
        for packet in packets:
            pcap.parse_dns(packet.payload)
            pcap.tls_server_name(packet.payload)
            pcap.http_request(packet.payload)
