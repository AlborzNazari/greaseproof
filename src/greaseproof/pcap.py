"""PCAP classic reader/writer and a pure-stdlib packet codec.

Layouts implemented here, and the checksum and fingerprint math that sits
on top of them, are explained in ``docs/ARCHITECTURE_AND_MATH.md``.

The codec builds and parses bytes. It does not open sockets.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_NS_LE = 0xA1B23C4D
PCAP_VERSION = (2, 4)
PCAP_SNAPLEN = 65535
PCAP_GLOBAL_LEN = 24
PCAP_RECORD_LEN = 16

LINKTYPE_ETHERNET = 1
ETHERTYPE_IPV4 = 0x0800
IPPROTO_TCP = 6
IPPROTO_UDP = 17

ETH_HEADER_LEN = 14
IPV4_MIN_HEADER_LEN = 20
UDP_HEADER_LEN = 8
TCP_MIN_HEADER_LEN = 20
DNS_HEADER_LEN = 12

DNS_TYPE_A = 1
DNS_CLASS_IN = 1
DNS_FLAG_RESPONSE = 0x8000

TLS_CONTENT_HANDSHAKE = 0x16
TLS_HANDSHAKE_CLIENT_HELLO = 0x01

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20

# RFC 8701 GREASE: a value whose low nibble of each byte is 0xA.
GREASE_MASK = 0x0F0F
GREASE_SENTINEL = 0x0A0A


def is_grease(value: int) -> bool:
    """Return True for a GREASE codepoint (0x0a0a, 0x1a1a, ... 0xfafa)."""
    return (value & GREASE_MASK) == GREASE_SENTINEL


def internet_checksum(data: bytes) -> int:
    """One's-complement checksum from RFC 1071.

    Sum 16-bit big-endian words, fold the end-around carry, and return the
    bitwise complement. A buffer whose checksum field was filled by this
    function sums back to 0. Odd lengths are padded with a zero byte for
    the sum only; the pad is not part of the packet.
    """
    if len(data) & 1:
        data = bytes(data) + b"\x00"
    total = 0
    for offset in range(0, len(data), 2):
        total += (data[offset] << 8) | data[offset + 1]
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def pack_ipv4(address: str) -> bytes:
    """Pack dotted IPv4 text into 4 bytes."""
    parts = address.split(".")
    if len(parts) != 4:
        raise ValueError(f"invalid IPv4 address {address!r}")
    octets = []
    for part in parts:
        if not part.isdigit():
            raise ValueError(f"invalid IPv4 address {address!r}")
        value = int(part)
        if value > 255:
            raise ValueError(f"invalid IPv4 address {address!r}")
        octets.append(value)
    return bytes(octets)


def format_ipv4(address: bytes) -> str:
    """Format 4 address bytes as dotted IPv4 text."""
    if len(address) != 4:
        raise ValueError("IPv4 address must be 4 bytes")
    return ".".join(str(octet) for octet in address)


def _check_mac(mac: bytes, label: str) -> None:
    if len(mac) != 6:
        raise ValueError(f"{label} must be 6 bytes")


def _check_port(port: int, label: str) -> None:
    if not 0 <= port <= 65535:
        raise ValueError(f"{label} port out of range")


@dataclass(frozen=True)
class PcapPacket:
    """One captured frame. ``orig_len`` defaults to the captured length."""

    ts_sec: int
    ts_usec: int
    data: bytes
    orig_len: int | None = None

    def __post_init__(self) -> None:
        if self.ts_sec < 0 or self.ts_sec > 0xFFFFFFFF:
            raise ValueError("pcap timestamp seconds out of range")
        if not 0 <= self.ts_usec <= 999_999:
            raise ValueError("pcap timestamp microseconds out of range")
        if self.orig_len is None:
            object.__setattr__(self, "orig_len", len(self.data))
        elif self.orig_len < len(self.data):
            raise ValueError("orig_len shorter than captured data")


def pcap_bytes(packets: list[PcapPacket]) -> bytes:
    """Serialize packets as a little-endian classic PCAP (magic 0xA1B2C3D4)."""
    out = bytearray()
    out += struct.pack(
        "<IHHIIII",
        PCAP_MAGIC_LE,
        PCAP_VERSION[0],
        PCAP_VERSION[1],
        0,
        0,
        PCAP_SNAPLEN,
        LINKTYPE_ETHERNET,
    )
    for packet in packets:
        captured = len(packet.data)
        if captured > PCAP_SNAPLEN:
            raise ValueError("packet exceeds snaplen")
        original = packet.orig_len if packet.orig_len is not None else captured
        out += struct.pack("<IIII", packet.ts_sec, packet.ts_usec, captured, original)
        out += packet.data
    return bytes(out)


def parse_pcap(data: bytes) -> list[PcapPacket]:
    """Parse a classic PCAP. Little-endian and big-endian files are accepted.

    Nanosecond-resolution PCAPs (magic 0xA1B23C4D) are rejected so a caller
    cannot silently treat nanoseconds as microseconds.
    """
    if len(data) < PCAP_GLOBAL_LEN:
        raise ValueError("pcap global header is truncated")
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic == PCAP_MAGIC_LE:
        endian = "<"
    elif magic == 0xD4C3B2A1:
        endian = ">"
    elif magic in (PCAP_MAGIC_NS_LE, 0x4D3CB2A1):
        raise ValueError("nanosecond-resolution pcaps are not supported")
    else:
        raise ValueError(f"unrecognized pcap magic {magic:#010x}")

    version_major, version_minor = struct.unpack_from(endian + "HH", data, 4)
    _thiszone, _sigfigs, snaplen, network = struct.unpack_from(endian + "IIII", data, 8)
    if (version_major, version_minor) != PCAP_VERSION:
        raise ValueError(f"unsupported pcap version {version_major}.{version_minor}")
    if network != LINKTYPE_ETHERNET:
        raise ValueError(f"unsupported link type {network}; ethernet (1) is required")

    packets: list[PcapPacket] = []
    offset = PCAP_GLOBAL_LEN
    while offset < len(data):
        if len(data) - offset < PCAP_RECORD_LEN:
            raise ValueError("pcap packet header is truncated")
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack_from(endian + "IIII", data, offset)
        offset += PCAP_RECORD_LEN
        if incl_len > snaplen:
            raise ValueError("captured length exceeds snaplen")
        if len(data) - offset < incl_len:
            raise ValueError("pcap packet data is truncated")
        payload = data[offset : offset + incl_len]
        offset += incl_len
        packets.append(PcapPacket(ts_sec, ts_usec, payload, orig_len))
    return packets


def write_pcap(path: str | Path, packets: list[PcapPacket]) -> None:
    """Write a little-endian classic PCAP."""
    Path(path).write_bytes(pcap_bytes(packets))


def read_pcap(path: str | Path) -> list[PcapPacket]:
    """Read a classic PCAP from disk."""
    return parse_pcap(Path(path).read_bytes())


@dataclass(frozen=True)
class EthernetFrame:
    dst: bytes
    src: bytes
    ethertype: int
    payload: bytes


def build_ethernet(dst: bytes, src: bytes, ethertype: int, payload: bytes) -> bytes:
    """Build an Ethernet II frame. The frame check sequence is not appended.

    Classic PCAP link-type 1 stores frames without the FCS, which is what
    tcpdump writes.
    """
    _check_mac(dst, "destination mac")
    _check_mac(src, "source mac")
    if not 0 <= ethertype <= 0xFFFF:
        raise ValueError("ethertype out of range")
    return dst + src + struct.pack("!H", ethertype) + payload


def parse_ethernet(frame: bytes) -> EthernetFrame:
    if len(frame) < ETH_HEADER_LEN:
        raise ValueError("truncated ethernet frame")
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    return EthernetFrame(frame[0:6], frame[6:12], ethertype, frame[ETH_HEADER_LEN:])


@dataclass(frozen=True)
class IPv4Packet:
    version: int
    ihl: int
    dscp_ecn: int
    total_length: int
    identification: int
    flags: int
    fragment_offset: int
    ttl: int
    protocol: int
    checksum: int
    src: bytes
    dst: bytes
    header: bytes
    payload: bytes

    @property
    def checksum_ok(self) -> bool:
        """True when the header, checksum included, sums to zero."""
        return internet_checksum(self.header) == 0


def build_ipv4(
    src: bytes,
    dst: bytes,
    protocol: int,
    payload: bytes,
    *,
    ttl: int = 64,
    identification: int = 0,
    dscp_ecn: int = 0,
    flags: int = 0x2,
    fragment_offset: int = 0,
) -> bytes:
    """Build an IPv4 header plus payload. The header checksum is computed."""
    if len(src) != 4 or len(dst) != 4:
        raise ValueError("IPv4 addresses must be 4 bytes")
    if not 0 <= ttl <= 255:
        raise ValueError("ttl out of range")
    if not 0 <= identification <= 0xFFFF:
        raise ValueError("identification out of range")
    if not 0 <= flags <= 7 or not 0 <= fragment_offset <= 0x1FFF:
        raise ValueError("invalid fragmentation field")
    if not 0 <= protocol <= 255 or not 0 <= dscp_ecn <= 255:
        raise ValueError("invalid ipv4 differentiated-services or protocol field")
    total_length = IPV4_MIN_HEADER_LEN + len(payload)
    if total_length > 0xFFFF:
        raise ValueError("ipv4 packet too large")
    flags_fragment = ((flags & 0x7) << 13) | (fragment_offset & 0x1FFF)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        dscp_ecn,
        total_length,
        identification,
        flags_fragment,
        ttl,
        protocol,
        0,
        src,
        dst,
    )
    checksum = internet_checksum(header)
    header = header[:10] + struct.pack("!H", checksum) + header[12:]
    return header + payload


def parse_ipv4(data: bytes) -> IPv4Packet:
    """Parse an IPv4 packet. ``total_length`` bounds the payload.

    A buffer longer than ``total_length`` is accepted. Ethernet padding is
    the usual reason. A buffer shorter than ``total_length`` is truncated.
    """
    if len(data) < IPV4_MIN_HEADER_LEN:
        raise ValueError("truncated ipv4 header")
    version = data[0] >> 4
    ihl = data[0] & 0x0F
    if version != 4:
        raise ValueError(f"unsupported IP version {version}")
    header_len = ihl * 4
    if ihl < 5 or len(data) < header_len:
        raise ValueError("truncated ipv4 header")
    dscp_ecn, total_length, identification, flags_fragment, ttl, protocol, checksum = (
        struct.unpack_from("!BHHHBBH", data, 1)
    )
    if total_length < header_len:
        raise ValueError("ipv4 total length smaller than the header")
    if total_length > len(data):
        raise ValueError("ipv4 total length exceeds the buffer")
    src = data[12:16]
    dst = data[16:20]
    return IPv4Packet(
        version=version,
        ihl=ihl,
        dscp_ecn=dscp_ecn,
        total_length=total_length,
        identification=identification,
        flags=flags_fragment >> 13,
        fragment_offset=flags_fragment & 0x1FFF,
        ttl=ttl,
        protocol=protocol,
        checksum=checksum,
        src=src,
        dst=dst,
        header=data[:header_len],
        payload=data[header_len:total_length],
    )


def pseudo_header(src: bytes, dst: bytes, protocol: int, length: int) -> bytes:
    """IPv4 pseudo-header used by UDP and TCP checksums."""
    if len(src) != 4 or len(dst) != 4:
        raise ValueError("IPv4 addresses must be 4 bytes")
    return src + dst + struct.pack("!BBH", 0, protocol, length)


def transport_checksum_ok(src: bytes, dst: bytes, protocol: int, segment: bytes) -> bool:
    """Validate a UDP or TCP checksum, including the IPv4 pseudo-header.

    A UDP checksum field of zero means the sender did not compute one and
    is treated as valid. TCP has no such exemption.
    """
    if protocol == IPPROTO_UDP and len(segment) >= UDP_HEADER_LEN:
        stored = struct.unpack_from("!H", segment, 6)[0]
        if stored == 0:
            return True
    covered = pseudo_header(src, dst, protocol, len(segment)) + segment
    return internet_checksum(covered) == 0


@dataclass(frozen=True)
class UDPDatagram:
    src_port: int
    dst_port: int
    length: int
    checksum: int
    payload: bytes


def build_udp(src_ip: bytes, dst_ip: bytes, src_port: int, dst_port: int, payload: bytes) -> bytes:
    """Build a UDP datagram. A computed checksum of zero is stored as 0xFFFF.

    RFC 768 reserves checksum zero for "not computed". The one's complement
    of an all-ones sum is zero, so a real zero checksum is transmitted as
    0xFFFF to keep the field distinct from "not computed".
    """
    _check_port(src_port, "udp source")
    _check_port(dst_port, "udp destination")
    length = UDP_HEADER_LEN + len(payload)
    if length > 0xFFFF:
        raise ValueError("udp datagram too large")
    header = struct.pack("!HHHH", src_port, dst_port, length, 0)
    checksum = internet_checksum(pseudo_header(src_ip, dst_ip, IPPROTO_UDP, length) + header + payload)
    if checksum == 0:
        checksum = 0xFFFF
    header = struct.pack("!HHHH", src_port, dst_port, length, checksum)
    return header + payload


def parse_udp(data: bytes) -> UDPDatagram:
    if len(data) < UDP_HEADER_LEN:
        raise ValueError("truncated udp header")
    src_port, dst_port, length, checksum = struct.unpack_from("!HHHH", data, 0)
    if length < UDP_HEADER_LEN or length > len(data):
        raise ValueError("bad udp length")
    return UDPDatagram(src_port, dst_port, length, checksum, data[UDP_HEADER_LEN:length])


@dataclass(frozen=True)
class TCPSegment:
    src_port: int
    dst_port: int
    seq: int
    ack: int
    data_offset: int
    flags: int
    window: int
    checksum: int
    urgent: int
    options: bytes
    payload: bytes


def build_tcp(
    src_ip: bytes,
    dst_ip: bytes,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes,
    *,
    window: int = 65535,
    urgent: int = 0,
    options: bytes = b"",
) -> bytes:
    """Build a TCP segment. Options are padded with NOP (0x01) to a 32-bit boundary."""
    _check_port(src_port, "tcp source")
    _check_port(dst_port, "tcp destination")
    if len(options) > 40:
        raise ValueError("tcp options longer than 40 bytes")
    padded = options
    if len(padded) % 4:
        padded = padded + bytes([0x01]) * (4 - len(padded) % 4)
    data_offset = 5 + len(padded) // 4
    offset_flags = (data_offset << 12) | (flags & 0x01FF)
    header = struct.pack(
        "!HHIIHHHH",
        src_port,
        dst_port,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        offset_flags,
        window,
        0,
        urgent,
    ) + padded
    length = len(header) + len(payload)
    checksum = internet_checksum(
        pseudo_header(src_ip, dst_ip, IPPROTO_TCP, length) + header + payload
    )
    header = header[:16] + struct.pack("!H", checksum) + header[18:]
    return header + payload


def parse_tcp(data: bytes) -> TCPSegment:
    if len(data) < TCP_MIN_HEADER_LEN:
        raise ValueError("truncated tcp header")
    src_port, dst_port, seq, ack, offset_flags, window, checksum, urgent = struct.unpack_from(
        "!HHIIHHHH", data, 0
    )
    data_offset = offset_flags >> 12
    header_len = data_offset * 4
    if data_offset < 5 or len(data) < header_len:
        raise ValueError("truncated tcp header")
    return TCPSegment(
        src_port=src_port,
        dst_port=dst_port,
        seq=seq,
        ack=ack,
        data_offset=data_offset,
        flags=offset_flags & 0x01FF,
        window=window,
        checksum=checksum,
        urgent=urgent,
        options=data[TCP_MIN_HEADER_LEN:header_len],
        payload=data[header_len:],
    )


def ethernet_ipv4_udp(
    *,
    dst_mac: bytes,
    src_mac: bytes,
    dst_ip: bytes,
    src_ip: bytes,
    dst_port: int,
    src_port: int,
    payload: bytes,
    identification: int,
    ttl: int = 64,
) -> bytes:
    """Assemble Ethernet + IPv4 + UDP around an application payload."""
    udp = build_udp(src_ip, dst_ip, src_port, dst_port, payload)
    ip = build_ipv4(src_ip, dst_ip, IPPROTO_UDP, udp, identification=identification, ttl=ttl)
    return build_ethernet(dst_mac, src_mac, ETHERTYPE_IPV4, ip)


def ethernet_ipv4_tcp(
    *,
    dst_mac: bytes,
    src_mac: bytes,
    dst_ip: bytes,
    src_ip: bytes,
    dst_port: int,
    src_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes,
    identification: int,
    ttl: int = 64,
    window: int = 65535,
) -> bytes:
    """Assemble Ethernet + IPv4 + TCP around an application payload."""
    tcp = build_tcp(
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        payload,
        window=window,
    )
    ip = build_ipv4(src_ip, dst_ip, IPPROTO_TCP, tcp, identification=identification, ttl=ttl)
    return build_ethernet(dst_mac, src_mac, ETHERTYPE_IPV4, ip)


def encode_qname(name: str) -> bytes:
    """Encode a domain name as uncompressed DNS wire labels.

    A trailing dot is ignored. The root name encodes as a single zero byte.
    Labels are ASCII, 1 to 63 bytes, and the whole name is at most 255 bytes
    on the wire (RFC 1035).
    """
    text = name[:-1] if name.endswith(".") else name
    if text == "":
        return b"\x00"
    encoded = bytearray()
    for label in text.split("."):
        try:
            raw = label.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError(f"DNS label {label!r} is not ASCII") from exc
        if not raw or len(raw) > 63:
            raise ValueError(f"DNS label {label!r} must be 1 to 63 bytes")
        encoded.append(len(raw))
        encoded += raw
    encoded.append(0)
    if len(encoded) > 255:
        raise ValueError("DNS name longer than 255 wire bytes")
    return bytes(encoded)


def decode_qname(data: bytes, offset: int) -> tuple[str, int]:
    """Decode a QNAME, following compression pointers (RFC 1035 §4.1.4).

    The returned offset is the first byte after the name on the original
    path. Pointer targets do not move that cursor. Pointer loops and
    unknown label types raise ``ValueError``.
    """
    labels: list[str] = []
    position = offset
    end = offset
    jumped = False
    seen: set[int] = set()
    hops = 0
    while True:
        if position in seen:
            raise ValueError("DNS compression pointer loop")
        seen.add(position)
        if position >= len(data):
            raise ValueError("truncated DNS name")
        length = data[position]
        if length == 0:
            if not jumped:
                end = position + 1
            break
        if length & 0xC0 == 0xC0:
            if position + 1 >= len(data):
                raise ValueError("truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | data[position + 1]
            if not jumped:
                end = position + 2
            position = pointer
            jumped = True
            hops += 1
            if hops > 16:
                raise ValueError("too many DNS compression pointers")
            continue
        if length & 0xC0:
            raise ValueError(f"unsupported DNS label type {length:#x}")
        position += 1
        if position + length > len(data):
            raise ValueError("truncated DNS label")
        labels.append(data[position : position + length].decode("ascii"))
        position += length
        if not jumped:
            end = position
    return ".".join(labels), end


@dataclass(frozen=True)
class DNSQuestion:
    qname: str
    qtype: int
    qclass: int


@dataclass(frozen=True)
class DNSRecord:
    name: str
    rtype: int
    rclass: int
    ttl: int
    rdata: bytes


@dataclass(frozen=True)
class DNSMessage:
    txid: int
    flags: int
    questions: tuple[DNSQuestion, ...]
    answers: tuple[DNSRecord, ...]
    authorities: tuple[DNSRecord, ...]
    additionals: tuple[DNSRecord, ...]

    @property
    def is_query(self) -> bool:
        return (self.flags & DNS_FLAG_RESPONSE) == 0


def build_dns_query(
    txid: int,
    qname: str,
    qtype: int = DNS_TYPE_A,
    qclass: int = DNS_CLASS_IN,
    flags: int = 0x0100,
) -> bytes:
    """Build a single-question DNS query. Flags default to recursion desired."""
    if not 0 <= txid <= 0xFFFF:
        raise ValueError("dns id out of range")
    header = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0)
    question = encode_qname(qname) + struct.pack("!HH", qtype, qclass)
    return header + question


def _parse_records(data: bytes, offset: int, count: int) -> tuple[tuple[DNSRecord, ...], int]:
    records: list[DNSRecord] = []
    for _ in range(count):
        name, offset = decode_qname(data, offset)
        if offset + 10 > len(data):
            raise ValueError("truncated DNS resource record")
        rtype, rclass, ttl, rdlength = struct.unpack_from("!HHIH", data, offset)
        offset += 10
        if offset + rdlength > len(data):
            raise ValueError("truncated DNS rdata")
        rdata = data[offset : offset + rdlength]
        offset += rdlength
        records.append(DNSRecord(name, rtype, rclass, ttl, rdata))
    return tuple(records), offset


def parse_dns_message(data: bytes) -> DNSMessage:
    """Parse a DNS message header, questions, and resource records."""
    if len(data) < DNS_HEADER_LEN:
        raise ValueError("truncated DNS header")
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack_from("!HHHHHH", data, 0)
    offset = DNS_HEADER_LEN
    questions: list[DNSQuestion] = []
    for _ in range(qdcount):
        qname, offset = decode_qname(data, offset)
        if offset + 4 > len(data):
            raise ValueError("truncated DNS question")
        qtype, qclass = struct.unpack_from("!HH", data, offset)
        offset += 4
        questions.append(DNSQuestion(qname, qtype, qclass))
    answers, offset = _parse_records(data, offset, ancount)
    authorities, offset = _parse_records(data, offset, nscount)
    additionals, offset = _parse_records(data, offset, arcount)
    if offset != len(data):
        raise ValueError("trailing bytes after DNS message")
    return DNSMessage(txid, flags, tuple(questions), answers, authorities, additionals)


@dataclass(frozen=True)
class TLSExtension:
    type: int
    data: bytes


@dataclass(frozen=True)
class ClientHello:
    """Parsed ClientHello. ``record_version`` is set when a record header was present."""

    legacy_version: int
    random: bytes
    session_id: bytes
    cipher_suites: tuple[int, ...]
    compression_methods: tuple[int, ...]
    extensions: tuple[TLSExtension, ...]
    record_version: int | None


def extension_sni(hostname: str) -> TLSExtension:
    """Server Name Indication extension (type 0) for a single host name."""
    host = hostname.encode("ascii")
    if not host or len(host) > 65535:
        raise ValueError("SNI hostname length out of range")
    # list_length covers name_type (1) + name_length (2) + host.
    body = struct.pack("!HBH", len(host) + 3, 0, len(host)) + host
    return TLSExtension(0, body)


def extension_supported_groups(groups: list[int] | tuple[int, ...]) -> TLSExtension:
    """supported_groups / elliptic curves (type 10)."""
    body = struct.pack("!H", 2 * len(groups)) + b"".join(struct.pack("!H", group) for group in groups)
    return TLSExtension(10, body)


def extension_ec_point_formats(formats: list[int] | tuple[int, ...]) -> TLSExtension:
    """ec_point_formats (type 11)."""
    raw = bytes(formats)
    if len(raw) > 255:
        raise ValueError("too many EC point formats")
    return TLSExtension(11, struct.pack("!B", len(raw)) + raw)


def extension_signature_algorithms(algorithms: list[int] | tuple[int, ...]) -> TLSExtension:
    """signature_algorithms (type 13)."""
    body = struct.pack("!H", 2 * len(algorithms)) + b"".join(
        struct.pack("!H", algorithm) for algorithm in algorithms
    )
    return TLSExtension(13, body)


def extension_supported_versions(versions: list[int] | tuple[int, ...]) -> TLSExtension:
    """supported_versions (type 43)."""
    blob = b"".join(struct.pack("!H", version) for version in versions)
    if len(blob) > 255:
        raise ValueError("supported_versions list too long")
    return TLSExtension(43, struct.pack("!B", len(blob)) + blob)


def extension_alpn(protocols: list[str] | tuple[str, ...]) -> TLSExtension:
    """ALPN (type 16) from ASCII protocol names."""
    return extension_alpn_raw([protocol.encode("ascii") for protocol in protocols])


def extension_alpn_raw(protocols: list[bytes] | tuple[bytes, ...]) -> TLSExtension:
    """ALPN (type 16) from raw protocol identifiers."""
    parts = bytearray()
    for protocol in protocols:
        if len(protocol) > 255:
            raise ValueError("ALPN protocol longer than 255 bytes")
        parts.append(len(protocol))
        parts += protocol
    if len(parts) > 65535:
        raise ValueError("ALPN list too long")
    return TLSExtension(16, struct.pack("!H", len(parts)) + bytes(parts))


def extension_key_share_placeholder(group: int = 0x001D, key: bytes | None = None) -> TLSExtension:
    """Structurally valid key_share (type 51) filled with placeholder bytes.

    The key bytes are a public-share shaped placeholder. Nothing in this
    project performs a handshake or treats them as key material.
    """
    share = bytes(range(32)) if key is None else key
    entry = struct.pack("!HH", group, len(share)) + share
    return TLSExtension(51, struct.pack("!H", len(entry)) + entry)


def build_client_hello(
    *,
    legacy_version: int,
    random: bytes,
    session_id: bytes,
    cipher_suites: list[int] | tuple[int, ...],
    compression_methods: list[int] | tuple[int, ...] | None = None,
    extensions: list[TLSExtension] | tuple[TLSExtension, ...] | None = None,
    record_version: int = 0x0301,
    wrap_record: bool = True,
) -> bytes:
    """Build a TLS ClientHello, optionally wrapped in a handshake record.

    ``record_version`` defaults to 0x0301. Clients send that record-layer
    version for compatibility; the real version lives in the legacy version
    field and, for TLS 1.3, in supported_versions.
    """
    if len(random) != 32:
        raise ValueError("ClientHello random must be 32 bytes")
    if len(session_id) > 32:
        raise ValueError("ClientHello session id longer than 32 bytes")
    if not 0 <= legacy_version <= 0xFFFF:
        raise ValueError("legacy version out of range")
    methods = (0,) if compression_methods is None else tuple(compression_methods)
    if len(methods) > 255:
        raise ValueError("too many compression methods")
    cipher_bytes = b"".join(struct.pack("!H", cipher) for cipher in cipher_suites)
    if len(cipher_bytes) > 0xFFFF:
        raise ValueError("cipher suite list too long")
    body = bytearray()
    body += struct.pack("!H", legacy_version)
    body += random
    body.append(len(session_id))
    body += session_id
    body += struct.pack("!H", len(cipher_bytes))
    body += cipher_bytes
    body.append(len(methods))
    body += bytes(methods)
    if extensions is not None:
        ext_bytes = bytearray()
        for extension in extensions:
            if len(extension.data) > 0xFFFF:
                raise ValueError("TLS extension too long")
            ext_bytes += struct.pack("!HH", extension.type, len(extension.data))
            ext_bytes += extension.data
        if len(ext_bytes) > 0xFFFF:
            raise ValueError("TLS extension block too long")
        body += struct.pack("!H", len(ext_bytes))
        body += ext_bytes
    if len(body) > 0xFFFFFF:
        raise ValueError("ClientHello too long")
    handshake = struct.pack("!B", TLS_HANDSHAKE_CLIENT_HELLO) + struct.pack("!I", len(body))[1:] + bytes(body)
    if not wrap_record:
        return handshake
    if len(handshake) > 0xFFFF:
        raise ValueError("TLS record too long")
    return struct.pack("!BHH", TLS_CONTENT_HANDSHAKE, record_version, len(handshake)) + handshake


def _read_u8(data: bytes, offset: int, what: str) -> tuple[int, int]:
    if offset >= len(data):
        raise ValueError(f"truncated {what}")
    return data[offset], offset + 1


def _read_u16(data: bytes, offset: int, what: str) -> tuple[int, int]:
    if offset + 2 > len(data):
        raise ValueError(f"truncated {what}")
    return struct.unpack_from("!H", data, offset)[0], offset + 2


def parse_client_hello(data: bytes) -> ClientHello:
    """Parse a ClientHello record or a bare handshake message."""
    record_version: int | None = None
    view = data
    if len(view) >= 5 and view[0] == TLS_CONTENT_HANDSHAKE:
        record_version = struct.unpack_from("!H", view, 1)[0]
        record_len = struct.unpack_from("!H", view, 3)[0]
        if len(view) < 5 + record_len:
            raise ValueError("truncated TLS record")
        if len(view) != 5 + record_len:
            raise ValueError("trailing bytes after TLS record")
        view = view[5 : 5 + record_len]
    if not view or view[0] != TLS_HANDSHAKE_CLIENT_HELLO:
        raise ValueError("not a ClientHello")
    if len(view) < 4:
        raise ValueError("truncated handshake header")
    handshake_len = int.from_bytes(view[1:4], "big")
    body = view[4:]
    if len(body) != handshake_len:
        raise ValueError("ClientHello length does not match the handshake header")
    offset = 0
    legacy_version, offset = _read_u16(body, offset, "legacy version")
    if offset + 32 > len(body):
        raise ValueError("truncated ClientHello random")
    random = body[offset : offset + 32]
    offset += 32
    session_len, offset = _read_u8(body, offset, "session id length")
    if offset + session_len > len(body):
        raise ValueError("truncated session id")
    session_id = body[offset : offset + session_len]
    offset += session_len
    cipher_len, offset = _read_u16(body, offset, "cipher suite length")
    if cipher_len % 2 or offset + cipher_len > len(body):
        raise ValueError("malformed cipher suite list")
    cipher_suites = tuple(
        struct.unpack_from("!H", body, offset + index)[0] for index in range(0, cipher_len, 2)
    )
    offset += cipher_len
    comp_len, offset = _read_u8(body, offset, "compression length")
    if offset + comp_len > len(body):
        raise ValueError("truncated compression methods")
    compression = tuple(body[offset : offset + comp_len])
    offset += comp_len
    extensions: list[TLSExtension] = []
    if offset < len(body):
        ext_len, offset = _read_u16(body, offset, "extension length")
        ext_end = offset + ext_len
        if ext_end != len(body):
            raise ValueError("extension block does not fill the ClientHello")
        while offset < ext_end:
            ext_type, offset = _read_u16(body, offset, "extension type")
            ext_data_len, offset = _read_u16(body, offset, "extension data length")
            if offset + ext_data_len > ext_end:
                raise ValueError("truncated TLS extension")
            extensions.append(TLSExtension(ext_type, body[offset : offset + ext_data_len]))
            offset += ext_data_len
    return ClientHello(
        legacy_version=legacy_version,
        random=random,
        session_id=session_id,
        cipher_suites=cipher_suites,
        compression_methods=compression,
        extensions=tuple(extensions),
        record_version=record_version,
    )


@dataclass(frozen=True)
class Dissected:
    """One frame pulled apart as far as this codec understands it."""

    packet: PcapPacket
    timestamp: float
    ethernet: EthernetFrame
    ipv4: IPv4Packet | None
    udp: UDPDatagram | None
    tcp: TCPSegment | None
    dns: DNSMessage | None
    client_hello: ClientHello | None


def dissect_packet(packet: PcapPacket) -> Dissected:
    """Dissect Ethernet, IPv4, UDP/TCP, and DNS or ClientHello when present.

    Malformed application payloads are left as ``None`` so a mixed capture
    can still be scored. Truncated Ethernet, IPv4, UDP, or TCP headers raise,
    because those are structural errors in the fixture.
    """
    ethernet = parse_ethernet(packet.data)
    ipv4: IPv4Packet | None = None
    udp: UDPDatagram | None = None
    tcp: TCPSegment | None = None
    dns: DNSMessage | None = None
    client_hello: ClientHello | None = None
    if ethernet.ethertype == ETHERTYPE_IPV4:
        ipv4 = parse_ipv4(ethernet.payload)
        if ipv4.protocol == IPPROTO_UDP:
            udp = parse_udp(ipv4.payload)
            if udp.payload and (udp.src_port == 53 or udp.dst_port == 53):
                try:
                    dns = parse_dns_message(udp.payload)
                except ValueError:
                    dns = None
        elif ipv4.protocol == IPPROTO_TCP:
            tcp = parse_tcp(ipv4.payload)
            if tcp.payload[:1] == bytes([TLS_CONTENT_HANDSHAKE]):
                try:
                    client_hello = parse_client_hello(tcp.payload)
                except ValueError:
                    client_hello = None
    timestamp = packet.ts_sec + packet.ts_usec / 1_000_000
    return Dissected(packet, timestamp, ethernet, ipv4, udp, tcp, dns, client_hello)
