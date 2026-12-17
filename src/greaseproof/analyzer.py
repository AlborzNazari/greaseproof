"""Signal analysis for DNS names, flow timing, and TLS ClientHello bytes.

The formulas are derived in ``docs/ARCHITECTURE_AND_MATH.md``. Each function
takes already-parsed bytes or timestamps and returns plain numbers. Nothing
here sends a packet.
"""

from __future__ import annotations

import hashlib
import math
import struct
from dataclasses import dataclass
from pathlib import Path

from greaseproof.pcap import (
    ClientHello,
    Dissected,
    PcapPacket,
    dissect_packet,
    format_ipv4,
    is_grease,
    read_pcap,
)

# JA4 version codes. Handshake record version is intentionally not consulted.
_JA4_VERSIONS = {
    0x0304: "13",
    0x0303: "12",
    0x0302: "11",
    0x0301: "10",
    0x0300: "s3",
    0x0002: "s2",
    0xFEFF: "d1",
    0xFEFD: "d2",
    0xFEFC: "d3",
}
_JA4_VERSION_NAMES = {
    "13": "TLS 1.3",
    "12": "TLS 1.2",
    "11": "TLS 1.1",
    "10": "TLS 1.0",
    "s3": "SSL 3.0",
    "s2": "SSL 2.0",
    "d1": "DTLS 1.0",
    "d2": "DTLS 1.2",
    "d3": "DTLS 1.3",
    "00": "unknown",
}


def shannon_entropy(data: bytes | str) -> float:
    """Shannon entropy in bits per symbol.

    ``H = -Σ p_i log2(p_i)`` over the byte histogram. An empty buffer and a
    single repeated symbol both have entropy 0. Strings are measured as
    their UTF-8 bytes. DNS labels in this project are ASCII, so the UTF-8
    bytes are the label bytes.
    """
    if isinstance(data, str):
        raw = data.encode("utf-8")
    else:
        raw = data
    size = len(raw)
    if size == 0:
        return 0.0
    counts = [0] * 256
    for byte in raw:
        counts[byte] += 1
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / size
            entropy -= probability * math.log2(probability)
    return entropy


def median(values: list[float]) -> float:
    """Median. Even lengths average the two central samples, matching ``statistics.median``."""
    if not values:
        raise ValueError("median of an empty sample")
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[mid]
    return 0.5 * (ordered[mid - 1] + ordered[mid])


@dataclass(frozen=True)
class InterarrivalStats:
    """Timing summary of one ordered timestamp series.

    ``count`` is the number of timestamps. ``stdev`` is the sample standard
    deviation of the inter-arrival times (Bessel's correction, divisor n-1).
    ``cv`` is ``stdev / mean``. ``periodicity`` is the normalized
    autocorrelation described on :func:`periodicity_score`.
    """

    count: int
    mean: float
    stdev: float
    cv: float
    periodicity: float


def periodicity_score(timestamps: list[float]) -> float:
    """Normalized autocorrelation of a point process at its median period.

    Timestamps are placed into bins of width ``median(IAT) / 5``. Let
    ``x_i`` be 1 when a bin contains an event and 0 otherwise, and let
    ``k*`` be the bin lag nearest the median inter-arrival. The score is

        ρ(k) = Σ_i (x_i - x̄)(x_{i+k} - x̄) / Σ_i (x_i - x̄)^2

    maximized over the five lags within two bins of ``k*``, then clamped
    to ``[0, 1]``. Negative correlation is not periodicity, so it scores 0.

    A zero-variance inter-arrival series is perfectly periodic. Pearson's
    estimator is undefined there (the energy in the denominator is zero),
    and the score is defined as 1.

    Fewer than 8 timestamps is too short to estimate a lag; the score is 0.
    """
    if len(timestamps) < 8:
        return 0.0
    ordered = sorted(timestamps)
    deltas = [ordered[index + 1] - ordered[index] for index in range(len(ordered) - 1)]
    period = median(deltas)
    if period <= 0:
        return 0.0
    mean_delta = sum(deltas) / len(deltas)
    if len(deltas) > 1:
        variance = sum((delta - mean_delta) ** 2 for delta in deltas) / (len(deltas) - 1)
    else:
        variance = 0.0
    if mean_delta > 0 and math.sqrt(variance) <= 1e-12 * mean_delta:
        return 1.0

    bin_width = period / 5.0
    span = ordered[-1] - ordered[0]
    if span <= 0 or bin_width <= 0:
        return 0.0
    nbins = int(span / bin_width) + 1
    if nbins > 100_000:
        bin_width = span / 100_000
        nbins = int(span / bin_width) + 1
    if nbins < 4:
        return 0.0
    series = [0.0] * nbins
    for timestamp in ordered:
        index = int((timestamp - ordered[0]) / bin_width)
        if 0 <= index < nbins:
            series[index] = 1.0
    center = sum(series) / nbins
    energy = sum((sample - center) ** 2 for sample in series)
    if energy <= 1e-15:
        return 0.0
    lag = max(1, int(round(period / bin_width)))

    def autocorrelation(lag_bins: int) -> float:
        if lag_bins <= 0 or lag_bins >= nbins:
            return 0.0
        covariance = 0.0
        for index in range(nbins - lag_bins):
            covariance += (series[index] - center) * (series[index + lag_bins] - center)
        return covariance / energy

    best = max(autocorrelation(candidate) for candidate in range(max(1, lag - 2), lag + 3))
    if best < 0.0:
        return 0.0
    if best > 1.0:
        return 1.0
    return best


def interarrival_statistics(timestamps: list[float]) -> InterarrivalStats:
    """Mean, sample standard deviation, CV, and periodicity of a timestamp series."""
    count = len(timestamps)
    if count < 2:
        return InterarrivalStats(count, 0.0, 0.0, math.inf, 0.0)
    ordered = sorted(timestamps)
    deltas = [ordered[index + 1] - ordered[index] for index in range(count - 1)]
    mean = sum(deltas) / len(deltas)
    if len(deltas) == 1:
        stdev = 0.0
    else:
        stdev = math.sqrt(sum((delta - mean) ** 2 for delta in deltas) / (len(deltas) - 1))
    if mean <= 0:
        cv = math.inf
    else:
        cv = stdev / mean
    return InterarrivalStats(count, mean, stdev, cv, periodicity_score(ordered))


def _extension(hello: ClientHello, ext_type: int) -> bytes | None:
    for extension in hello.extensions:
        if extension.type == ext_type:
            return extension.data
    return None


def _u16_list(data: bytes) -> list[int]:
    if len(data) % 2:
        raise ValueError("odd-length 16-bit TLS vector")
    return [struct.unpack_from("!H", data, offset)[0] for offset in range(0, len(data), 2)]


def ja3_string(hello: ClientHello) -> str:
    """JA3 string: ``TLSVersion,Ciphers,Extensions,EllipticCurves,ECPointFormats``.

    Values are decimal, field order is the order on the wire, and GREASE
    codepoints are removed. Missing curves or point formats stay empty, so
    the commas that separate the five fields remain.
    """
    ciphers = "-".join(str(cipher) for cipher in hello.cipher_suites if not is_grease(cipher))
    extensions = "-".join(
        str(extension.type) for extension in hello.extensions if not is_grease(extension.type)
    )
    curves = ""
    group_data = _extension(hello, 10)
    if group_data is not None:
        if len(group_data) < 2:
            raise ValueError("truncated supported_groups extension")
        list_len = struct.unpack_from("!H", group_data, 0)[0]
        if 2 + list_len > len(group_data):
            raise ValueError("truncated supported_groups extension")
        curves = "-".join(
            str(group) for group in _u16_list(group_data[2 : 2 + list_len]) if not is_grease(group)
        )
    points = ""
    point_data = _extension(hello, 11)
    if point_data is not None:
        if not point_data:
            raise ValueError("truncated ec_point_formats extension")
        list_len = point_data[0]
        if 1 + list_len > len(point_data):
            raise ValueError("truncated ec_point_formats extension")
        points = "-".join(str(point) for point in point_data[1 : 1 + list_len])
    return f"{hello.legacy_version},{ciphers},{extensions},{curves},{points}"


def ja3_hash(hello: ClientHello) -> str:
    """MD5 hex digest of :func:`ja3_string`. MD5 is the published JA3 step."""
    return hashlib.md5(ja3_string(hello).encode("ascii")).hexdigest()


def ja4_alpn_token(protocol: bytes) -> str:
    """First and last JA4 character of one ALPN value.

    When both ends are ASCII alphanumeric, those characters are used. A
    single character is repeated. Otherwise the result is the first and last
    character of the value's lowercase hex. An empty value is ``00``.
    """
    if not protocol:
        return "00"

    def alphanumeric(byte: int) -> bool:
        return 0x30 <= byte <= 0x39 or 0x41 <= byte <= 0x5A or 0x61 <= byte <= 0x7A

    if alphanumeric(protocol[0]) and alphanumeric(protocol[-1]):
        return chr(protocol[0]) + chr(protocol[-1])
    hexed = protocol.hex()
    return hexed[0] + hexed[-1]


def _first_alpn(hello: ClientHello) -> bytes | None:
    data = _extension(hello, 16)
    if data is None:
        return None
    if len(data) < 2:
        raise ValueError("truncated ALPN extension")
    list_len = struct.unpack_from("!H", data, 0)[0]
    blob = data[2 : 2 + list_len]
    if 2 + list_len > len(data):
        raise ValueError("truncated ALPN extension")
    if not blob:
        return b""
    name_len = blob[0]
    if 1 + name_len > len(blob):
        raise ValueError("truncated ALPN protocol")
    return blob[1 : 1 + name_len]


def ja4_version_code(hello: ClientHello) -> str:
    """Two-character JA4 version. supported_versions wins over legacy_version."""
    data = _extension(hello, 43)
    versions: list[int] = []
    if data is not None:
        if not data:
            raise ValueError("truncated supported_versions extension")
        list_len = data[0]
        blob = data[1 : 1 + list_len]
        if 1 + list_len > len(data):
            raise ValueError("truncated supported_versions extension")
        versions = [version for version in _u16_list(blob) if not is_grease(version)]
    chosen = max(versions) if versions else hello.legacy_version
    return _JA4_VERSIONS.get(chosen, "00")


def ja4_version_name(hello: ClientHello) -> str:
    """Human-readable name for :func:`ja4_version_code`."""
    return _JA4_VERSION_NAMES.get(ja4_version_code(hello), "unknown")


def _signature_algorithms(hello: ClientHello) -> list[int]:
    data = _extension(hello, 13)
    if data is None:
        return []
    if len(data) < 2:
        raise ValueError("truncated signature_algorithms extension")
    list_len = struct.unpack_from("!H", data, 0)[0]
    if 2 + list_len > len(data):
        raise ValueError("truncated signature_algorithms extension")
    return [algorithm for algorithm in _u16_list(data[2 : 2 + list_len]) if not is_grease(algorithm)]


def _count2(count: int) -> str:
    return f"{min(count, 99):02d}"


def _sha12(text: str) -> str:
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:12]


@dataclass(frozen=True)
class JA4Parts:
    """The three JA4 sections and the pre-hash lists they were built from."""

    a: str
    b: str
    c: str
    cipher_list: str
    extension_list: str
    signature_list: str
    protocol: str

    @property
    def fingerprint(self) -> str:
        return f"{self.a}_{self.b}_{self.c}"

    @property
    def raw(self) -> str:
        """Sorted raw form: ``a_ciphers_extensions_signatures``."""
        return f"{self.a}_{self.cipher_list}_{self.extension_list}_{self.signature_list}"


def ja4_parts(hello: ClientHello, protocol: str = "t") -> JA4Parts:
    """Build JA4 sections from a ClientHello.

    ``protocol`` is ``t`` for TLS over TCP, ``q`` for QUIC, or ``d`` for DTLS.
    This codec synthesizes TCP, so callers normally leave the default.

    Cipher and extension hashes follow the FoxIO JA4 specification: GREASE
    is removed, ciphers are sorted as 4-digit hex, extensions are sorted and
    omit SNI (0x0000) and ALPN (0x0010), and signature algorithms stay in
    wire order after an underscore. The extension *count* still includes
    SNI and ALPN. An empty cipher list or an empty sorted extension list
    hashes as ``000000000000`` rather than the hash of an empty string.
    """
    if protocol not in {"t", "q", "d"}:
        raise ValueError("JA4 protocol must be t, q, or d")
    ciphers = [cipher for cipher in hello.cipher_suites if not is_grease(cipher)]
    extensions = [extension.type for extension in hello.extensions if not is_grease(extension.type)]
    has_sni = 0 in extensions
    alpn = _first_alpn(hello)
    alpn_token = "00" if alpn is None else ja4_alpn_token(alpn)
    section_a = (
        f"{protocol}{ja4_version_code(hello)}{'d' if has_sni else 'i'}"
        f"{_count2(len(ciphers))}{_count2(len(extensions))}{alpn_token}"
    )
    cipher_list = ",".join(sorted(f"{cipher:04x}" for cipher in ciphers))
    section_b = _sha12(cipher_list) if cipher_list else "000000000000"
    hashed_extensions = [ext for ext in extensions if ext not in (0x0000, 0x0010)]
    extension_list = ",".join(sorted(f"{ext:04x}" for ext in hashed_extensions))
    signature_list = ",".join(f"{algorithm:04x}" for algorithm in _signature_algorithms(hello))
    if not extension_list:
        section_c = "000000000000"
    elif signature_list:
        section_c = _sha12(f"{extension_list}_{signature_list}")
    else:
        section_c = _sha12(extension_list)
    return JA4Parts(section_a, section_b, section_c, cipher_list, extension_list, signature_list, protocol)


def ja4_fingerprint(hello: ClientHello, protocol: str = "t") -> str:
    """JA4 fingerprint ``a_b_c``."""
    return ja4_parts(hello, protocol).fingerprint


@dataclass(frozen=True)
class DnsSignal:
    query_count: int
    duration: float
    query_rate: float
    mean_qname_entropy: float
    max_qname_entropy: float
    mean_label_length: float
    max_label_entropy: float
    max_label_length: int
    queries: tuple[str, ...]


@dataclass(frozen=True)
class FlowSignal:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    packets: int
    mean_iat: float
    stdev_iat: float
    cv: float
    periodicity: float


@dataclass(frozen=True)
class BeaconSignal:
    flows: tuple[FlowSignal, ...]


@dataclass(frozen=True)
class HelloSignal:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    ja3: str
    ja3_string: str
    ja4: str
    ja4_raw: str
    version: str


@dataclass(frozen=True)
class TlsSignal:
    hellos: tuple[HelloSignal, ...]


@dataclass(frozen=True)
class Analysis:
    packet_count: int
    dns: DnsSignal
    beacon: BeaconSignal
    tls: TlsSignal


def _label_entropy(qname: str) -> tuple[float, int]:
    labels = [label for label in qname.split(".") if label]
    if not labels:
        return 0.0, 0
    return max(shannon_entropy(label) for label in labels), max(len(label) for label in labels)


def analyze_dns(packets: list[Dissected]) -> DnsSignal:
    """Entropy and rate of DNS queries. Responses are ignored."""
    queries: list[str] = []
    times: list[float] = []
    entropies: list[float] = []
    label_entropies: list[float] = []
    label_lengths: list[int] = []
    for packet in packets:
        if packet.dns is None or not packet.dns.is_query or not packet.dns.questions:
            continue
        qname = packet.dns.questions[0].qname
        label_entropy, label_length = _label_entropy(qname)
        queries.append(qname)
        times.append(packet.timestamp)
        entropies.append(shannon_entropy(qname))
        label_entropies.append(label_entropy)
        label_lengths.append(label_length)
    count = len(queries)
    if count == 0:
        return DnsSignal(0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0, ())
    duration = max(times) - min(times)
    rate = count / duration if duration > 0 else 0.0
    return DnsSignal(
        query_count=count,
        duration=duration,
        query_rate=rate,
        mean_qname_entropy=sum(entropies) / count,
        max_qname_entropy=max(entropies),
        mean_label_length=sum(label_lengths) / count,
        max_label_entropy=max(label_entropies),
        max_label_length=max(label_lengths),
        queries=tuple(queries),
    )


def analyze_beacon(packets: list[Dissected]) -> BeaconSignal:
    """Per-flow inter-arrival statistics for UDP and TCP 5-tuples.

    Flows with a single packet have no interval and are omitted.
    """
    grouped: dict[tuple[str, str, int, int, str], list[float]] = {}
    for packet in packets:
        if packet.ipv4 is None:
            continue
        if packet.udp is not None:
            protocol = "udp"
            src_port = packet.udp.src_port
            dst_port = packet.udp.dst_port
        elif packet.tcp is not None:
            protocol = "tcp"
            src_port = packet.tcp.src_port
            dst_port = packet.tcp.dst_port
        else:
            continue
        key = (
            format_ipv4(packet.ipv4.src),
            format_ipv4(packet.ipv4.dst),
            src_port,
            dst_port,
            protocol,
        )
        grouped.setdefault(key, []).append(packet.timestamp)
    flows: list[FlowSignal] = []
    for key, timestamps in grouped.items():
        if len(timestamps) < 2:
            continue
        stats = interarrival_statistics(timestamps)
        flows.append(
            FlowSignal(
                src_ip=key[0],
                dst_ip=key[1],
                src_port=key[2],
                dst_port=key[3],
                protocol=key[4],
                packets=stats.count,
                mean_iat=stats.mean,
                stdev_iat=stats.stdev,
                cv=stats.cv,
                periodicity=stats.periodicity,
            )
        )
    return BeaconSignal(tuple(flows))


def analyze_tls(packets: list[Dissected]) -> TlsSignal:
    """JA3 and JA4 for every parsed ClientHello."""
    hellos: list[HelloSignal] = []
    for packet in packets:
        if packet.client_hello is None or packet.ipv4 is None or packet.tcp is None:
            continue
        hello = packet.client_hello
        parts = ja4_parts(hello)
        hellos.append(
            HelloSignal(
                src_ip=format_ipv4(packet.ipv4.src),
                dst_ip=format_ipv4(packet.ipv4.dst),
                src_port=packet.tcp.src_port,
                dst_port=packet.tcp.dst_port,
                ja3=ja3_hash(hello),
                ja3_string=ja3_string(hello),
                ja4=parts.fingerprint,
                ja4_raw=parts.raw,
                version=ja4_version_name(hello),
            )
        )
    return TlsSignal(tuple(hellos))


def analyze_packets(packets: list[PcapPacket]) -> Analysis:
    """Dissect a packet list and compute DNS, beacon, and TLS signals."""
    dissected = [dissect_packet(packet) for packet in packets]
    return Analysis(
        packet_count=len(packets),
        dns=analyze_dns(dissected),
        beacon=analyze_beacon(dissected),
        tls=analyze_tls(dissected),
    )


def analyze_file(path: str | Path) -> Analysis:
    """Read a PCAP and analyze it."""
    return analyze_packets(read_pcap(path))


def _json_number(value: float) -> float | None:
    if math.isfinite(value):
        return round(value, 6)
    return None


def analysis_to_dict(analysis: Analysis) -> dict[str, object]:
    """JSON-ready view of an analysis. Non-finite numbers become null."""
    dns = analysis.dns
    return {
        "packets": analysis.packet_count,
        "dns": {
            "query_count": dns.query_count,
            "duration": _json_number(dns.duration),
            "query_rate": _json_number(dns.query_rate),
            "mean_qname_entropy": _json_number(dns.mean_qname_entropy),
            "max_qname_entropy": _json_number(dns.max_qname_entropy),
            "mean_label_length": _json_number(dns.mean_label_length),
            "max_label_entropy": _json_number(dns.max_label_entropy),
            "max_label_length": dns.max_label_length,
            "queries": list(dns.queries),
        },
        "beacon": {
            "flows": [
                {
                    "src_ip": flow.src_ip,
                    "dst_ip": flow.dst_ip,
                    "src_port": flow.src_port,
                    "dst_port": flow.dst_port,
                    "protocol": flow.protocol,
                    "packets": flow.packets,
                    "mean_iat": _json_number(flow.mean_iat),
                    "stdev_iat": _json_number(flow.stdev_iat),
                    "cv": _json_number(flow.cv),
                    "periodicity": _json_number(flow.periodicity),
                }
                for flow in analysis.beacon.flows
            ]
        },
        "tls": {
            "client_hellos": [
                {
                    "src_ip": hello.src_ip,
                    "dst_ip": hello.dst_ip,
                    "src_port": hello.src_port,
                    "dst_port": hello.dst_port,
                    "version": hello.version,
                    "ja3": hello.ja3,
                    "ja3_string": hello.ja3_string,
                    "ja4": hello.ja4,
                    "ja4_raw": hello.ja4_raw,
                }
                for hello in analysis.tls.hellos
            ]
        },
    }
