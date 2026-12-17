"""PCAP framing, header round-trips, and checksums."""

from __future__ import annotations

import struct

import pytest

from greaseproof.pcap import (
    IPPROTO_TCP,
    IPPROTO_UDP,
    PcapPacket,
    TCP_ACK,
    TCP_PSH,
    TCP_SYN,
    build_ipv4,
    build_tcp,
    build_udp,
    dissect_packet,
    ethernet_ipv4_udp,
    internet_checksum,
    pack_ipv4,
    parse_ethernet,
    parse_ipv4,
    parse_pcap,
    parse_tcp,
    parse_udp,
    pcap_bytes,
    transport_checksum_ok,
)
from greaseproof.scenarios import build_corpus


def test_pcap_round_trip_and_little_endian_magic() -> None:
    packet = PcapPacket(1_700_000_000, 42, b"\x11\x22\x33\x44")
    raw = pcap_bytes([packet])
    assert raw[:4] == b"\xd4\xc3\xb2\xa1"
    parsed = parse_pcap(raw)
    assert parsed == [packet]
    assert parsed[0].orig_len == 4


def test_pcap_rejects_bad_magic_truncation_and_nanoseconds() -> None:
    with pytest.raises(ValueError, match="magic"):
        parse_pcap(b"\x00" * 24)
    raw = pcap_bytes([PcapPacket(1, 0, b"abcdef")])
    with pytest.raises(ValueError, match="truncated"):
        parse_pcap(raw[:-1])
    nanosecond = bytearray(pcap_bytes([]))
    struct.pack_into("<I", nanosecond, 0, 0xA1B23C4D)
    with pytest.raises(ValueError, match="nanosecond"):
        parse_pcap(bytes(nanosecond))


def test_pcap_reads_big_endian_files() -> None:
    payload = b"\xab\xcd"
    raw = struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    raw += struct.pack(">IIII", 9, 8, len(payload), len(payload) + 4)
    raw += payload
    parsed = parse_pcap(raw)
    assert len(parsed) == 1
    assert parsed[0].ts_sec == 9
    assert parsed[0].ts_usec == 8
    assert parsed[0].data == payload
    assert parsed[0].orig_len == len(payload) + 4


def test_ipv4_checksum_matches_hand_calculation() -> None:
    # version/ihl 0x45, total length 20, protocol 17, everything else zero.
    # Word sum = 0x4500 + 0x0014 + 0x0011 = 0x4525. Complement = 0xBADA.
    words = [0x4500, 0x0014, 0x0000, 0x0000, 0x0011, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000]
    assert sum(words) == 0x4525
    assert (~0x4525) & 0xFFFF == 0xBADA
    packet = build_ipv4(
        b"\x00" * 4,
        b"\x00" * 4,
        IPPROTO_UDP,
        b"",
        ttl=0,
        identification=0,
        flags=0,
    )
    assert packet[10:12] == b"\xba\xda"
    parsed = parse_ipv4(packet)
    assert parsed.checksum_ok
    assert parsed.protocol == IPPROTO_UDP
    assert parsed.payload == b""


def test_ipv4_ihl_selects_the_payload() -> None:
    # 24-byte header: IHL 6, one option word, payload b"XYZ".
    header = bytearray(struct.pack(
        "!BBHHHBBH4s4s",
        0x46,
        0,
        27,
        7,
        0,
        64,
        IPPROTO_UDP,
        0,
        b"\x0a\x00\x00\x01",
        b"\x0a\x00\x00\x02",
    ))
    header += b"\x01\x01\x00\x00"
    checksum = internet_checksum(bytes(header))
    header[10:12] = struct.pack("!H", checksum)
    parsed = parse_ipv4(bytes(header) + b"XYZ" + b"\x00\x00")
    assert parsed.ihl == 6
    assert parsed.payload == b"XYZ"
    assert parsed.checksum_ok
    assert parsed.identification == 7


def test_checksum_detects_a_flipped_bit() -> None:
    src = pack_ipv4("10.0.0.2")
    dst = pack_ipv4("10.0.0.53")
    frame = ethernet_ipv4_udp(
        dst_mac=bytes.fromhex("020000000002"),
        src_mac=bytes.fromhex("020000000001"),
        dst_ip=dst,
        src_ip=src,
        dst_port=53,
        src_port=40000,
        payload=b"abc",
        identification=1,
    )
    parsed = dissect_packet(PcapPacket(1, 0, frame))
    assert parsed.ipv4 is not None and parsed.udp is not None
    assert parsed.ipv4.checksum_ok
    assert transport_checksum_ok(src, dst, IPPROTO_UDP, parsed.ipv4.payload)
    flipped = bytearray(frame)
    flipped[-1] ^= 0x01
    broken = dissect_packet(PcapPacket(1, 0, bytes(flipped)))
    assert broken.ipv4 is not None
    assert transport_checksum_ok(src, dst, IPPROTO_UDP, broken.ipv4.payload) is False


def test_udp_and_tcp_checksums_round_trip_including_zero_udp() -> None:
    src = pack_ipv4("10.0.0.1")
    dst = pack_ipv4("10.0.0.2")
    odd = build_udp(src, dst, 1234, 53, b"abc")
    assert parse_udp(odd).payload == b"abc"
    assert transport_checksum_ok(src, dst, IPPROTO_UDP, odd)

    found_zero = False
    for value in range(65536):
        datagram = build_udp(src, dst, 1, 2, struct.pack("!H", value))
        if datagram[6:8] == b"\xff\xff":
            found_zero = True
            assert transport_checksum_ok(src, dst, IPPROTO_UDP, datagram)
            break
    assert found_zero

    segment = build_tcp(src, dst, 44000, 443, 1000, 2000, TCP_PSH | TCP_ACK, b"xyz", options=b"\x01\x01")
    parsed = parse_tcp(segment)
    assert parsed.payload == b"xyz"
    assert parsed.flags == (TCP_PSH | TCP_ACK)
    assert parsed.data_offset == 6
    assert transport_checksum_ok(src, dst, IPPROTO_TCP, segment)
    assert parse_tcp(build_tcp(src, dst, 1, 2, 10, 0, TCP_SYN, b"")).flags & TCP_SYN


def test_generated_corpus_checksums_and_headers() -> None:
    for case in build_corpus(42):
        assert case.packets
        previous = -1
        for packet in case.packets:
            stamp = packet.ts_sec * 1_000_000 + packet.ts_usec
            assert stamp > previous
            previous = stamp
            parsed = dissect_packet(packet)
            assert parsed.ethernet.ethertype == 0x0800
            assert parsed.ipv4 is not None and parsed.ipv4.checksum_ok
            if parsed.udp is not None:
                assert transport_checksum_ok(
                    parsed.ipv4.src, parsed.ipv4.dst, IPPROTO_UDP, parsed.ipv4.payload
                )
            if parsed.tcp is not None:
                assert transport_checksum_ok(
                    parsed.ipv4.src, parsed.ipv4.dst, IPPROTO_TCP, parsed.ipv4.payload
                )


def test_tls_handshake_acknowledgement_advances_by_the_payload() -> None:
    case = next(item for item in build_corpus(1) if item.filename == "benign_tls.pcap")
    handshake = [dissect_packet(packet) for packet in case.packets[:5]]
    syn, synack, ack, data, server_ack = handshake
    assert syn.tcp is not None and syn.tcp.flags & TCP_SYN
    assert synack.tcp is not None and synack.tcp.flags & (TCP_SYN | TCP_ACK)
    assert ack.tcp is not None and ack.tcp.flags & TCP_ACK
    assert data.client_hello is not None and data.tcp is not None
    assert server_ack.tcp is not None
    assert server_ack.tcp.ack == data.tcp.seq + len(data.tcp.payload)
    assert parse_ethernet(data.packet.data).src == bytes.fromhex("020000000001")
