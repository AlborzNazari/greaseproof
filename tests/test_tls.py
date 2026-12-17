"""JA3 and JA4, including published vectors and GREASE filtering."""

from __future__ import annotations

import hashlib

from greaseproof.analyzer import (
    ja3_hash,
    ja3_string,
    ja4_alpn_token,
    ja4_fingerprint,
    ja4_parts,
    ja4_version_code,
)
from greaseproof.pcap import (
    TLSExtension,
    build_client_hello,
    extension_alpn,
    extension_alpn_raw,
    extension_ec_point_formats,
    extension_signature_algorithms,
    extension_sni,
    extension_supported_groups,
    extension_supported_versions,
    is_grease,
    parse_client_hello,
)
from greaseproof.scenarios import render_client_hello


SALESFORCE_JA3 = "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0"
SALESFORCE_JA3_BARE = "769,4-5-10-9-100-98-3-6-19-18-99,,,"
HANDBOOK_JA3 = "771,4865-4866-4867-49195-49199,0-10-11-13-16-43-45-51,29-23-24,0"

FOX_CIPHERS = (
    0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030,
    0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035,
)
FOX_SIGNATURES = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601)
FOX_EXTENSION_TYPES = (
    0x001B, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002D, 0x000D,
    0x0005, 0x0023, 0x0012, 0x002B, 0xFF01, 0x000B, 0x000A, 0x0015,
)
FOX_CIPHER_LIST = "002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9"
FOX_EXTENSION_LIST = "0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01"
FOX_SIGNATURE_LIST = "0403,0804,0401,0503,0805,0501,0806,0601"
FOX_JA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"


def _hello(record: bytes):
    parsed = parse_client_hello(record)
    again = parse_client_hello(build_client_hello(
        legacy_version=parsed.legacy_version,
        random=parsed.random,
        session_id=parsed.session_id,
        cipher_suites=parsed.cipher_suites,
        compression_methods=parsed.compression_methods,
        extensions=parsed.extensions,
        record_version=parsed.record_version or 0x0301,
        wrap_record=parsed.record_version is not None,
    ))
    assert again.cipher_suites == parsed.cipher_suites
    assert again.extensions == parsed.extensions
    assert again.random == parsed.random
    return parsed


def test_grease_codepoint_mask() -> None:
    grease = [
        0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
        0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
    ]
    assert all(is_grease(value) for value in grease)
    assert not is_grease(0x0A0B)
    assert not is_grease(0x1301)
    assert not is_grease(0x0033)


def test_ja3_published_vectors_and_grease_filter() -> None:
    assert hashlib.md5(SALESFORCE_JA3.encode()).hexdigest() == "ada70206e40642a3e4461f35503241d5"
    assert hashlib.md5(SALESFORCE_JA3_BARE.encode()).hexdigest() == "de350869b8c85de67a350c8d186f11e6"
    assert hashlib.md5(HANDBOOK_JA3.encode()).hexdigest() == "0c55049b7c3967e9b529134ee3c1bcc7"

    salesforce = _hello(build_client_hello(
        legacy_version=769,
        random=bytes(32),
        session_id=b"",
        cipher_suites=[47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4],
        extensions=[
            TLSExtension(0, b"\x00\x00"),
            extension_supported_groups([23, 24, 25]),
            extension_ec_point_formats([0]),
        ],
        wrap_record=False,
    ))
    assert ja3_string(salesforce) == SALESFORCE_JA3
    assert ja3_hash(salesforce) == "ada70206e40642a3e4461f35503241d5"

    greased = _hello(build_client_hello(
        legacy_version=769,
        random=b"\x11" * 32,
        session_id=b"\x22",
        cipher_suites=[0x0A0A, 47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4],
        extensions=[
            TLSExtension(0x0A0A, b""),
            TLSExtension(0, b"\x00\x00"),
            extension_supported_groups([0x1A1A, 23, 24, 25]),
            extension_ec_point_formats([0]),
            TLSExtension(0xBABA, b"\x00"),
        ],
        wrap_record=True,
    ))
    assert ja3_string(greased) == SALESFORCE_JA3
    assert ja3_hash(greased) == ja3_hash(salesforce)

    bare = _hello(build_client_hello(
        legacy_version=769,
        random=bytes(32),
        session_id=b"",
        cipher_suites=[4, 5, 10, 9, 100, 98, 3, 6, 19, 18, 99],
        extensions=None,
        wrap_record=False,
    ))
    assert ja3_string(bare) == SALESFORCE_JA3_BARE
    assert bare.extensions == ()

    handbook = _hello(build_client_hello(
        legacy_version=771,
        random=bytes(32),
        session_id=bytes(32),
        cipher_suites=[4865, 4866, 4867, 49195, 49199],
        extensions=[
            extension_sni("www.example.com"),
            extension_supported_groups([29, 23, 24]),
            extension_ec_point_formats([0]),
            extension_signature_algorithms([0x0403]),
            extension_alpn(["h2"]),
            extension_supported_versions([0x0304]),
            TLSExtension(45, b"\x01\x01"),
            TLSExtension(51, b"\x00\x00"),
        ],
    ))
    assert ja3_string(handbook) == HANDBOOK_JA3
    assert ja3_hash(handbook) == "0c55049b7c3967e9b529134ee3c1bcc7"


def _fox_extensions() -> list[TLSExtension]:
    extensions: list[TLSExtension] = []
    for ext_type in FOX_EXTENSION_TYPES:
        if ext_type == 0x0000:
            extensions.append(extension_sni("www.example.com"))
        elif ext_type == 0x0010:
            extensions.append(extension_alpn(["h2"]))
        elif ext_type == 0x002B:
            extensions.append(extension_supported_versions([0x0304]))
        elif ext_type == 0x000D:
            extensions.append(extension_signature_algorithms(FOX_SIGNATURES))
        elif ext_type == 0x000A:
            extensions.append(extension_supported_groups(()))
        elif ext_type == 0x000B:
            extensions.append(extension_ec_point_formats(()))
        else:
            extensions.append(TLSExtension(ext_type, b""))
    return extensions


def test_ja4_published_hashes_and_full_fingerprint() -> None:
    assert hashlib.sha256(FOX_CIPHER_LIST.encode()).hexdigest()[:12] == "8daaf6152771"
    preimage = f"{FOX_EXTENSION_LIST}_{FOX_SIGNATURE_LIST}"
    assert hashlib.sha256(preimage.encode()).hexdigest()[:12] == "e5627efa2ab1"
    assert hashlib.sha256(FOX_EXTENSION_LIST.encode()).hexdigest()[:12] == "6d807ffa2a79"

    hello = _hello(build_client_hello(
        legacy_version=0x0303,
        random=bytes(range(32)),
        session_id=bytes(32),
        cipher_suites=FOX_CIPHERS,
        extensions=_fox_extensions(),
    ))
    parts = ja4_parts(hello)
    assert parts.cipher_list == FOX_CIPHER_LIST
    assert parts.extension_list == FOX_EXTENSION_LIST
    assert parts.signature_list == FOX_SIGNATURE_LIST
    assert parts.fingerprint == FOX_JA4
    assert ja4_fingerprint(hello) == FOX_JA4
    assert ja4_version_code(hello) == "13"

    preserved_extensions: list[TLSExtension] = [TLSExtension(0x0A0A, b"\x00")]
    for extension in _fox_extensions():
        if extension.type == 0x002B:
            preserved_extensions.append(extension_supported_versions([0x7A7A, 0x0304]))
        else:
            preserved_extensions.append(extension)
    preserved = _hello(build_client_hello(
        legacy_version=0x0303,
        random=bytes(32),
        session_id=b"",
        cipher_suites=(0xEAEA, *FOX_CIPHERS),
        extensions=preserved_extensions,
    ))
    assert ja4_fingerprint(preserved) == FOX_JA4
    assert ja4_version_code(preserved) == "13"


def test_ja4_empty_cipher_and_extension_lists_are_zero() -> None:
    hello = _hello(build_client_hello(
        legacy_version=0x0303,
        random=bytes(32),
        session_id=b"",
        cipher_suites=[],
        extensions=[extension_sni("a.example"), extension_alpn(["h2"])],
        wrap_record=False,
    ))
    parts = ja4_parts(hello)
    assert parts.a == "t12d0002h2"
    assert parts.b == "000000000000"
    assert parts.c == "000000000000"


def test_ja4_alpn_tokens_match_the_spec_examples() -> None:
    assert ja4_alpn_token(b"h2") == "h2"
    assert ja4_alpn_token(b"http/1.1") == "h1"
    assert ja4_alpn_token(b"a") == "aa"
    assert ja4_alpn_token(b"") == "00"
    assert ja4_alpn_token(bytes((0xAB,))) == "ab"
    assert ja4_alpn_token(bytes((0x20,))) == "20"
    assert ja4_alpn_token(bytes((0xAB, 0xCD))) == "ad"
    assert ja4_alpn_token(bytes((0x20, 0x61))) == "21"
    assert ja4_alpn_token(bytes((0x30, 0xAB))) == "3b"
    assert ja4_alpn_token(bytes((0x61, 0x20))) == "60"
    assert ja4_alpn_token(bytes((0x30, 0x31, 0xAB, 0xCD))) == "3d"
    assert ja4_alpn_token(bytes((0x30, 0xAB, 0xCD, 0x31))) == "01"

    empty = _hello(build_client_hello(
        legacy_version=0x0303,
        random=bytes(32),
        session_id=b"",
        cipher_suites=[0x002F],
        extensions=[extension_alpn_raw([b"\xab\xcd"])],
        wrap_record=False,
    ))
    assert ja4_fingerprint(empty).startswith("t12i0101ad_")


def test_browser_and_grease_profiles_share_fingerprints() -> None:
    clean = parse_client_hello(render_client_hello(
        "browser", random_bytes=b"\x00" * 32, session_id=b"\x11" * 32, grease=False
    ))
    grease = parse_client_hello(render_client_hello(
        "browser", random_bytes=b"\xff" * 32, session_id=b"\x22" * 32, grease=True
    ))
    anomalous = parse_client_hello(render_client_hello(
        "anomalous", random_bytes=b"\x33" * 32, session_id=b"", grease=False
    ))
    assert any(is_grease(cipher) for cipher in grease.cipher_suites)
    assert any(is_grease(extension.type) for extension in grease.extensions)
    assert ja3_hash(clean) == ja3_hash(grease)
    assert ja4_fingerprint(clean) == ja4_fingerprint(grease)
    assert ja3_hash(anomalous) != ja3_hash(clean)
    assert ja4_fingerprint(anomalous) != ja4_fingerprint(clean)
    assert ja4_version_code(clean) == "13"
    assert ja4_version_code(anomalous) == "12"
    assert ja4_fingerprint(anomalous).startswith("t12i")
