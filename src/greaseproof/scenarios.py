"""Seeded benign and anomalous traffic scenarios.

Every byte written to a PCAP comes from ``random.Random(seed)`` and fixed
profile constants. The same seed produces the same files. Timing distributions
are chosen so the beacon detector has a real gap to measure: exponential
inter-arrivals for the Poisson baseline, and a constant period plus a few
percent of uniform jitter for the periodic flow.

Payloads are inert markers and ordinary protocol fields. The module does not
open sockets.
"""

from __future__ import annotations

import json
import math
import random
import struct
from dataclasses import dataclass
from pathlib import Path

from greaseproof import __version__
from greaseproof.pcap import (
    PcapPacket,
    TCP_ACK,
    TCP_PSH,
    TCP_SYN,
    TLSExtension,
    build_client_hello,
    build_dns_query,
    ethernet_ipv4_tcp,
    ethernet_ipv4_udp,
    write_pcap,
    extension_alpn,
    extension_ec_point_formats,
    extension_key_share_placeholder,
    extension_signature_algorithms,
    extension_sni,
    extension_supported_groups,
    extension_supported_versions,
    pack_ipv4,
)

# Fixed clock so a fixture does not depend on the wall clock.
EPOCH = 1_700_000_000

CLIENT_MAC = bytes.fromhex("020000000001")
SERVER_MAC = bytes.fromhex("020000000002")
CLIENT_IP = pack_ipv4("10.0.0.2")
DNS_IP = pack_ipv4("10.0.0.53")
BEACON_IP = pack_ipv4("10.0.0.99")
WEB_IP = pack_ipv4("10.0.0.80")

DNS_QUERY_COUNT = 24
BEACON_PACKET_COUNT = 64
TLS_CONNECTION_COUNT = 2
POISSON_MEAN_IAT = 1.0
BEACON_PERIOD = 10.0
BEACON_JITTER_RATIO = 0.04

BENIGN_LABELS = (
    "www",
    "mail",
    "api",
    "cdn",
    "static",
    "images",
    "login",
    "docs",
    "blog",
    "status",
)
BENIGN_ZONES = ("example.com", "example.org", "example.net")
ANOMALOUS_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
ANOMALOUS_LABEL_LENGTH = 48

# Browser-shaped TLS 1.3 profile. It is a stable baseline for this harness,
# not a claim that any particular browser build emits these exact bytes.
BROWSER_CIPHERS = (
    0x1301,  # TLS_AES_128_GCM_SHA256
    0x1302,  # TLS_AES_256_GCM_SHA384
    0x1303,  # TLS_CHACHA20_POLY1305_SHA256
    0xC02C,  # TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0xC02B,  # TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0xC030,  # TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    0xC02F,  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0x009C,  # TLS_RSA_WITH_AES_128_GCM_SHA256
    0x009D,  # TLS_RSA_WITH_AES_256_GCM_SHA384
    0x002F,  # TLS_RSA_WITH_AES_128_CBC_SHA
    0x0035,  # TLS_RSA_WITH_AES_256_CBC_SHA
)
BROWSER_GROUPS = (0x001D, 0x0017, 0x0018)  # x25519, secp256r1, secp384r1
BROWSER_SIGNATURES = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601)
BROWSER_VERSIONS = (0x0304, 0x0303)
BROWSER_SNI = "www.example.com"

# Legacy cipher list used as the non-baseline ClientHello. These are suite
# identifiers in a normal handshake field, included so the fingerprint
# differs from the browser profile above.
ANOMALOUS_CIPHERS = (
    0x0004,  # TLS_RSA_WITH_RC4_128_MD5
    0x0005,  # TLS_RSA_WITH_RC4_128_SHA
    0x000A,  # TLS_RSA_WITH_3DES_EDE_CBC_SHA
    0x002F,  # TLS_RSA_WITH_AES_128_CBC_SHA
    0x0035,  # TLS_RSA_WITH_AES_256_CBC_SHA
)


@dataclass(frozen=True)
class ScenarioCase:
    filename: str
    label: str
    family: str
    description: str
    packets: tuple[PcapPacket, ...]


def poisson_timestamps(
    rng: random.Random,
    count: int,
    mean_iat: float,
    t0: float = 0.0,
) -> list[float]:
    """Event times of a Poisson process: exponential inter-arrival gaps.

    The exponential variate is ``-mean * ln(1 - U)`` with ``U`` drawn from
    ``[0, 1)``. The theoretical coefficient of variation of those gaps is 1.
    """
    if count < 0:
        raise ValueError("count must be non-negative")
    if mean_iat <= 0:
        raise ValueError("mean inter-arrival must be positive")
    times: list[float] = []
    clock = t0
    for _ in range(count):
        clock += -mean_iat * math.log(1.0 - rng.random())
        times.append(clock)
    return times


def jittered_timestamps(
    rng: random.Random,
    count: int,
    period: float,
    jitter_ratio: float,
    t0: float = 0.0,
) -> list[float]:
    """Event times with gap ``period + Uniform(-ratio * period, +ratio * period)``."""
    if count < 0:
        raise ValueError("count must be non-negative")
    if period <= 0:
        raise ValueError("period must be positive")
    if not 0 <= jitter_ratio < 1:
        raise ValueError("jitter ratio must be in [0, 1)")
    half = period * jitter_ratio
    times: list[float] = []
    clock = t0
    for _ in range(count):
        clock += period + rng.uniform(-half, half)
        times.append(clock)
    return times


def anomalous_label(rng: random.Random, length: int = ANOMALOUS_LABEL_LENGTH) -> str:
    """A length-48 label whose symbol frequencies do not depend on the seed.

    Twenty-four alphabet symbols appear once and twelve appear twice. The
    seed only shuffles positions, so the Shannon entropy is identical for
    every seed. See the entropy section of the math notes for the value.
    """
    if length != ANOMALOUS_LABEL_LENGTH:
        raise ValueError("this generator is defined for the balanced 48-character label")
    counts = [1] * len(ANOMALOUS_ALPHABET)
    for index in range(12):
        counts[index] += 1
    chars: list[str] = []
    for symbol, count in zip(ANOMALOUS_ALPHABET, counts, strict=True):
        chars.extend([symbol] * count)
    rng.shuffle(chars)
    return "".join(chars)


def benign_qname(rng: random.Random) -> str:
    """A short dictionary name such as ``www.example.com``."""
    return f"{rng.choice(BENIGN_LABELS)}.{rng.choice(BENIGN_ZONES)}"


def browser_extensions(server_name: str = BROWSER_SNI) -> tuple[TLSExtension, ...]:
    """Extension list for the synthetic browser baseline, in wire order."""
    return (
        extension_sni(server_name),
        TLSExtension(23, b""),  # extended_master_secret
        TLSExtension(65281, b"\x00"),  # renegotiation_info, empty
        extension_supported_groups(BROWSER_GROUPS),
        extension_ec_point_formats((0,)),
        TLSExtension(35, b""),  # session_ticket
        extension_alpn(("h2", "http/1.1")),
        TLSExtension(5, b"\x01\x00\x00\x00\x00"),  # status_request, empty OCSP
        extension_signature_algorithms(BROWSER_SIGNATURES),
        extension_key_share_placeholder(),
        TLSExtension(45, b"\x01\x01"),  # psk_key_exchange_modes: psk_dhe_ke
        extension_supported_versions(BROWSER_VERSIONS),
    )


def anomalous_extensions() -> tuple[TLSExtension, ...]:
    """A short legacy extension list: point formats and a status request, nothing else."""
    return (
        extension_ec_point_formats((0,)),
        TLSExtension(5, b"\x01\x00\x00\x00\x00"),
    )


def _prepend_group(extension: TLSExtension, group: int) -> TLSExtension:
    list_len = struct.unpack("!H", extension.data[:2])[0]
    groups = extension.data[2 : 2 + list_len]
    updated = struct.pack("!H", group) + groups
    return TLSExtension(10, struct.pack("!H", len(updated)) + updated)


def _prepend_version(extension: TLSExtension, version: int) -> TLSExtension:
    list_len = extension.data[0]
    versions = extension.data[1 : 1 + list_len]
    updated = struct.pack("!H", version) + versions
    return TLSExtension(43, struct.pack("!B", len(updated)) + updated)


def apply_grease(
    ciphers: tuple[int, ...] | list[int],
    extensions: tuple[TLSExtension, ...] | list[TLSExtension],
) -> tuple[list[int], list[TLSExtension]]:
    """Insert fixed GREASE values into a browser ClientHello.

    A cipher, an extension, a supported group, and a supported version are
    added. After GREASE filtering, JA3 and JA4 match the ungreased profile.
    """
    greased_ciphers = [0x1A1A, *ciphers]
    greased_extensions: list[TLSExtension] = []
    inserted = False
    for extension in extensions:
        current = extension
        if current.type == 10:
            current = _prepend_group(current, 0xBABA)
        elif current.type == 43:
            current = _prepend_version(current, 0x7A7A)
        greased_extensions.append(current)
        if current.type == 0 and not inserted:
            greased_extensions.append(TLSExtension(0x3A3A, b"\x00"))
            inserted = True
    if not inserted:
        greased_extensions.append(TLSExtension(0x3A3A, b"\x00"))
    return greased_ciphers, greased_extensions


def render_client_hello(
    profile: str,
    *,
    random_bytes: bytes,
    session_id: bytes,
    grease: bool = False,
) -> bytes:
    """Render a ClientHello record for ``browser`` or ``anomalous``."""
    if profile == "browser":
        legacy = 0x0303
        ciphers: list[int] | tuple[int, ...] = BROWSER_CIPHERS
        extensions: list[TLSExtension] | tuple[TLSExtension, ...] = browser_extensions()
    elif profile == "anomalous":
        if grease:
            raise ValueError("GREASE is applied to the browser profile")
        legacy = 0x0303
        ciphers = ANOMALOUS_CIPHERS
        extensions = anomalous_extensions()
    else:
        raise ValueError(f"unknown ClientHello profile {profile!r}")
    if grease:
        ciphers, extensions = apply_grease(ciphers, extensions)
    return build_client_hello(
        legacy_version=legacy,
        random=random_bytes,
        session_id=session_id,
        cipher_suites=ciphers,
        extensions=extensions,
    )


class _Identification:
    def __init__(self) -> None:
        self._value = 1

    def next(self) -> int:
        current = self._value
        self._value += 1
        return current


def _stamp(offsets: list[float]) -> list[tuple[int, int]]:
    """Convert second offsets to strictly increasing PCAP timestamps."""
    last = -1
    stamped: list[tuple[int, int]] = []
    for offset in offsets:
        micros = int(round((EPOCH + offset) * 1_000_000))
        if micros <= last:
            micros = last + 1
        last = micros
        stamped.append(divmod(micros, 1_000_000))
    return stamped


def _frames_to_packets(frames: list[tuple[float, bytes]]) -> tuple[PcapPacket, ...]:
    stamps = _stamp([offset for offset, _frame in frames])
    return tuple(
        PcapPacket(sec, usec, frame) for (sec, usec), (_offset, frame) in zip(stamps, frames, strict=True)
    )


def _dns_case(
    filename: str,
    label: str,
    description: str,
    qnames: list[str],
    offsets: list[float],
    rng: random.Random,
    ident: _Identification,
) -> ScenarioCase:
    frames: list[tuple[float, bytes]] = []
    for index, (qname, offset) in enumerate(zip(qnames, offsets, strict=True)):
        payload = build_dns_query(rng.randrange(0, 65536), qname)
        frame = ethernet_ipv4_udp(
            dst_mac=SERVER_MAC,
            src_mac=CLIENT_MAC,
            dst_ip=DNS_IP,
            src_ip=CLIENT_IP,
            dst_port=53,
            src_port=40000 + index,
            payload=payload,
            identification=ident.next(),
        )
        frames.append((offset, frame))
    return ScenarioCase(filename, label, "dns", description, _frames_to_packets(frames))


def _beacon_payload(sequence: int) -> bytes:
    """Inert marker. The timing, not the payload, is the signal."""
    return struct.pack("!I", sequence) + b"LABS"


def _udp_flow_case(
    filename: str,
    label: str,
    description: str,
    offsets: list[float],
    ident: _Identification,
) -> ScenarioCase:
    frames: list[tuple[float, bytes]] = []
    for sequence, offset in enumerate(offsets):
        frame = ethernet_ipv4_udp(
            dst_mac=SERVER_MAC,
            src_mac=CLIENT_MAC,
            dst_ip=BEACON_IP,
            src_ip=CLIENT_IP,
            dst_port=443,
            src_port=41000,
            payload=_beacon_payload(sequence),
            identification=ident.next(),
        )
        frames.append((offset, frame))
    return ScenarioCase(filename, label, "beacon", description, _frames_to_packets(frames))


def _tcp_handshake(
    *,
    ident: _Identification,
    rng: random.Random,
    sport: int,
    payload: bytes,
    t0: float,
) -> list[tuple[float, bytes]]:
    """Three-way handshake plus one client data segment and a server ACK."""
    client_isn = rng.randrange(1, 1_000_000_000)
    server_isn = rng.randrange(1, 1_000_000_000)
    client_seq = client_isn + 1
    server_seq = server_isn + 1

    def client(flags: int, seq: int, ack: int, body: bytes) -> bytes:
        return ethernet_ipv4_tcp(
            dst_mac=SERVER_MAC,
            src_mac=CLIENT_MAC,
            dst_ip=WEB_IP,
            src_ip=CLIENT_IP,
            dst_port=443,
            src_port=sport,
            seq=seq,
            ack=ack,
            flags=flags,
            payload=body,
            identification=ident.next(),
        )

    def server(flags: int, seq: int, ack: int, body: bytes) -> bytes:
        return ethernet_ipv4_tcp(
            dst_mac=CLIENT_MAC,
            src_mac=SERVER_MAC,
            dst_ip=CLIENT_IP,
            src_ip=WEB_IP,
            dst_port=sport,
            src_port=443,
            seq=seq,
            ack=ack,
            flags=flags,
            payload=body,
            identification=ident.next(),
        )

    return [
        (t0, client(TCP_SYN, client_isn, 0, b"")),
        (t0 + 0.001, server(TCP_SYN | TCP_ACK, server_isn, client_seq, b"")),
        (t0 + 0.002, client(TCP_ACK, client_seq, server_seq, b"")),
        (t0 + 0.003, client(TCP_PSH | TCP_ACK, client_seq, server_seq, payload)),
        (t0 + 0.004, server(TCP_ACK, server_seq, client_seq + len(payload), b"")),
    ]


def _tls_case(
    filename: str,
    label: str,
    description: str,
    profile: str,
    grease: bool,
    rng: random.Random,
    ident: _Identification,
    port_base: int,
) -> ScenarioCase:
    frames: list[tuple[float, bytes]] = []
    for index in range(TLS_CONNECTION_COUNT):
        record = render_client_hello(
            profile,
            random_bytes=rng.randbytes(32),
            session_id=rng.randbytes(32),
            grease=grease,
        )
        frames.extend(
            _tcp_handshake(
                ident=ident,
                rng=rng,
                sport=port_base + index,
                payload=record,
                t0=float(index),
            )
        )
    return ScenarioCase(filename, label, "tls", description, _frames_to_packets(frames))


def build_corpus(seed: int) -> list[ScenarioCase]:
    """Build the labeled fixture set for one seed, in stable case order."""
    rng = random.Random(seed)
    ident = _Identification()

    benign_names = [benign_qname(rng) for _ in range(DNS_QUERY_COUNT)]
    benign_dns_times = poisson_timestamps(rng, DNS_QUERY_COUNT, 0.5)
    anomalous_names = [
        f"{anomalous_label(rng)}.example.com" for _ in range(DNS_QUERY_COUNT)
    ]
    anomalous_dns_times = poisson_timestamps(rng, DNS_QUERY_COUNT, 0.5)
    poisson_times = poisson_timestamps(rng, BEACON_PACKET_COUNT, POISSON_MEAN_IAT)
    beacon_times = jittered_timestamps(
        rng, BEACON_PACKET_COUNT, BEACON_PERIOD, BEACON_JITTER_RATIO
    )

    cases = [
        _dns_case(
            "benign_dns.pcap",
            "benign",
            "Dictionary DNS names with Poisson query timing. Labels are short and low entropy.",
            benign_names,
            benign_dns_times,
            rng,
            ident,
        ),
        _dns_case(
            "anomalous_dns.pcap",
            "anomalous",
            "48-character labels from a balanced alphabet. Timing matches the benign DNS profile.",
            anomalous_names,
            anomalous_dns_times,
            rng,
            ident,
        ),
        _udp_flow_case(
            "benign_poisson.pcap",
            "benign",
            "One UDP flow with exponential inter-arrival times, the signature of a Poisson process.",
            poisson_times,
            ident,
        ),
        _udp_flow_case(
            "anomalous_beacon.pcap",
            "anomalous",
            "One UDP flow with a fixed period and small uniform jitter. Same 5-tuple shape as the Poisson baseline.",
            beacon_times,
            ident,
        ),
        _tls_case(
            "benign_tls.pcap",
            "benign",
            "Browser-shaped TLS 1.3 ClientHello used as the fingerprint baseline.",
            "browser",
            False,
            rng,
            ident,
            44000,
        ),
        _tls_case(
            "benign_tls_grease.pcap",
            "benign",
            "The browser profile with GREASE cipher, extension, group, and version values inserted.",
            "browser",
            True,
            rng,
            ident,
            44100,
        ),
        _tls_case(
            "anomalous_tls.pcap",
            "anomalous",
            "TLS 1.2 ClientHello with a short legacy cipher list, no SNI, and no ALPN.",
            "anomalous",
            False,
            rng,
            ident,
            44200,
        ),
    ]
    return cases


def write_corpus(out: Path, seed: int) -> list[ScenarioCase]:
    """Write PCAP fixtures and ``manifest.json`` for ``seed`` under ``out``."""
    cases = build_corpus(seed)
    out.mkdir(parents=True, exist_ok=True)
    manifest = {
        "generator": "greaseproof",
        "version": __version__,
        "seed": seed,
        "cases": [
            {
                "file": case.filename,
                "label": case.label,
                "family": case.family,
                "description": case.description,
                "packets": len(case.packets),
            }
            for case in cases
        ],
    }
    for case in cases:
        write_pcap(out / case.filename, list(case.packets))
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return cases
