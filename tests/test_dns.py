"""DNS wire-format encoding, compression, and fixture queries."""

from __future__ import annotations

import struct

import pytest

from greaseproof.pcap import (
    DNS_TYPE_A,
    build_dns_query,
    decode_qname,
    dissect_packet,
    encode_qname,
    parse_dns_message,
)
from greaseproof.scenarios import build_corpus

DNS_HEADER_OFFSET = 12


def test_qname_round_trip_and_root() -> None:
    for name in ("www.example.com", "example.com.", ""):
        wire = encode_qname(name)
        decoded, offset = decode_qname(wire, 0)
        assert offset == len(wire)
        assert decoded == name.rstrip(".")
    assert encode_qname("www.example.com") == b"\x03www\x07example\x03com\x00"
    message = parse_dns_message(build_dns_query(0x1234, "www.example.com"))
    assert message.txid == 0x1234
    assert message.is_query
    assert message.questions[0].qname == "www.example.com"
    assert message.questions[0].qtype == DNS_TYPE_A
    assert message.answers == ()


def test_qname_rejects_bad_labels() -> None:
    with pytest.raises(ValueError):
        encode_qname("a..b")
    with pytest.raises(ValueError):
        encode_qname("a" * 64 + ".com")
    with pytest.raises(ValueError):
        encode_qname("exámple.com")


def test_compression_pointer_and_loop() -> None:
    question = encode_qname("www.example.com")
    header = struct.pack("!HHHHHH", 1, 0x8180, 1, 1, 0, 0)
    answer_name = struct.pack("!H", 0xC000 | DNS_HEADER_OFFSET)
    answer = answer_name + struct.pack("!HHIH", 1, 1, 60, 4) + bytes((93, 184, 216, 34))
    parsed = parse_dns_message(header + question + struct.pack("!HH", 1, 1) + answer)
    assert parsed.questions[0].qname == "www.example.com"
    assert parsed.answers[0].name == "www.example.com"
    assert parsed.answers[0].ttl == 60
    assert parsed.answers[0].rdata == bytes((93, 184, 216, 34))
    assert parsed.is_query is False

    suffix = encode_qname("example.com")
    # Pointer to offset 0, where the suffix name was written in front of this label.
    partial = b"\x03api" + struct.pack("!H", 0xC000)
    buffer = suffix + partial
    decoded, end = decode_qname(buffer, len(suffix))
    assert decoded == "api.example.com"
    assert end == len(buffer)

    with pytest.raises(ValueError, match="loop"):
        decode_qname(bytes((0xC0, 0x00)), 0)


def test_fixture_queries_survive_the_pcap() -> None:
    benign = next(case for case in build_corpus(42) if case.filename == "benign_dns.pcap")
    anomalous = next(case for case in build_corpus(42) if case.filename == "anomalous_dns.pcap")
    benign_names = []
    for packet in benign.packets:
        parsed = dissect_packet(packet)
        assert parsed.dns is not None and parsed.dns.is_query
        assert parsed.udp is not None and parsed.udp.dst_port == 53
        benign_names.append(parsed.dns.questions[0].qname)
        assert len(parsed.dns.questions[0].qname.split(".")[0]) <= 8
    assert len(benign_names) == 24

    for packet in anomalous.packets:
        parsed = dissect_packet(packet)
        assert parsed.dns is not None
        label = parsed.dns.questions[0].qname.split(".")[0]
        assert len(label) == 48
        assert parsed.dns.questions[0].qname.endswith(".example.com")
