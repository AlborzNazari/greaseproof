# Architecture and math

This note is the derivation behind the code. Each section names the function that implements it. The goal is that you can recompute a checksum, an entropy, a periodicity score, or a JA3 hash from the bytes and land on the same digits the tests lock in.

The program builds frames in memory and writes classic PCAP files. It does not open a socket.

## Corpus

`scenarios.build_corpus(seed)` draws every random choice from `random.Random(seed)`. Timestamps are offsets from the fixed epoch `1_700_000_000`, rounded to microseconds and forced to be strictly increasing. Two calls with the same seed produce the same bytes. A different seed produces different bytes. `tests/test_verifier.py` locks the SHA-256 of the seed-42 corpus.

Seven fixtures, three families:

| File | Label | What changes relative to its benign twin |
| --- | --- | --- |
| `benign_dns.pcap` | benign | Dictionary labels, exponential query gaps |
| `anomalous_dns.pcap` | anomalous | One 48-character balanced label per query. The gap distribution matches the benign DNS profile |
| `benign_poisson.pcap` | benign | 64 UDP packets, exponential gaps, mean 1 s |
| `anomalous_beacon.pcap` | anomalous | 64 UDP packets, period 10 s, uniform jitter ±4%. Same 5-tuple, same payload shape |
| `benign_tls.pcap` | benign | Browser-shaped TLS 1.3 ClientHello |
| `benign_tls_grease.pcap` | benign | That profile plus GREASE cipher, extension, group, and version |
| `anomalous_tls.pcap` | anomalous | TLS 1.2 ClientHello, five legacy ciphers, no SNI, no ALPN |

The beacon payload is a 4-byte counter plus the ASCII marker `LABS`. It exists so the flow has bytes to checksum. The detector never looks at it.

## PCAP

`pcap.pcap_bytes` writes a little-endian classic PCAP (libpcap). The 24-byte global header is:

| Offset | Size | Field | Value we write |
| --- | --- | --- | --- |
| 0 | 4 | magic | `0xA1B2C3D4`, stored as bytes `d4 c3 b2 a1` |
| 4 | 2 | version major | 2 |
| 6 | 2 | version minor | 4 |
| 8 | 4 | thiszone | 0 |
| 12 | 4 | sigfigs | 0 |
| 16 | 4 | snaplen | 65535 |
| 20 | 4 | network | 1 (Ethernet) |

Each record is a 16-byte header (`ts_sec`, `ts_usec`, `incl_len`, `orig_len`, all `uint32`) followed by the frame. We set `incl_len == orig_len` because nothing is sliced off. The reader accepts little-endian and big-endian files. It rejects the nanosecond magic `0xA1B23C4D`, so a nanosecond clock cannot be read as microseconds by mistake.

`ts_usec` is required to be in `0 .. 999_999`.

## Ethernet, IPv4, UDP, TCP

Frames are Ethernet II without the frame check sequence. That is what link-type 1 captures from tcpdump: destination MAC (6), source MAC (6), EtherType (2). EtherType `0x0800` is IPv4. Addresses in the fixtures are locally administered: `02:00:00:00:00:01` and `02:00:00:00:00:02`.

The IPv4 header we generate is 20 bytes (IHL = 5), DF set, protocol 6 or 17. The parser honors IHL, so a longer header still yields the right payload, and it trusts `total_length` rather than the buffer length. Ethernet padding can make the buffer longer than the IP packet. A short buffer is an error.

UDP is 8 bytes plus payload. TCP is 20 bytes plus options padded to a 32-bit boundary with NOP (`0x01`), then the payload. Flags use the usual low bits: FIN `0x01`, SYN `0x02`, RST `0x04`, PSH `0x08`, ACK `0x10`.

A TLS fixture is one handshake: client SYN, server SYN-ACK, client ACK, client PSH-ACK carrying the ClientHello, server ACK. The server ACK advances by the ClientHello length, which a test checks.

## Internet checksum

`pcap.internet_checksum` is the RFC 1071 one's-complement sum.

1. Pad a trailing byte with zero if the length is odd. The pad is not written into the packet.
2. Sum the 16-bit big-endian words.
3. Fold the end-around carry until the sum fits in 16 bits: `sum = (sum & 0xFFFF) + (sum >> 16)`.
4. Return the bitwise complement.

A header whose checksum field was filled this way sums back to zero, which is how `IPv4Packet.checksum_ok` and `transport_checksum_ok` check a packet.

Worked example. Header with version/IHL `0x45`, total length 20, protocol 17 (UDP), and every other field zero:

```text
0x4500 + 0x0014 + 0x0011 = 0x4525
~0x4525 = 0xBADA
```

`build_ipv4` emits checksum bytes `ba da` for that header. The test recomputes `~0x4525 & 0xFFFF` itself, so the expected value is not produced by calling the function under test.

UDP and TCP cover the IPv4 pseudo-header plus the segment:

```text
src (4) | dst (4) | zero (1) | protocol (1) | segment length (2) | segment
```

RFC 768 reserves UDP checksum `0x0000` for "not computed". The complement of an all-ones sum is zero, so a real zero result is stored as `0xFFFF`. TCP has no such exemption. A flipped payload bit makes `transport_checksum_ok` return false. Every generated frame is checked this way.

## DNS

`encode_qname` writes uncompressed labels: one length byte, the ASCII bytes, and a terminating zero. A label is 1 to 63 bytes. The whole wire name is at most 255 bytes. A trailing dot is ignored. The root name is a single zero.

A query is the 12-byte header plus one question:

| Offset | Field |
| --- | --- |
| 0 | ID |
| 2 | flags (`0x0100`, recursion desired, for the fixtures) |
| 4 | QDCOUNT = 1 |
| 6 | ANCOUNT |
| 8 | NSCOUNT |
| 10 | ARCOUNT |

Then QNAME, QTYPE, QCLASS. Fixtures ask for type A (`1`), class IN (`1`).

`decode_qname` follows compression pointers. The top two bits `11` mark a pointer; the next 14 bits are the offset from the start of the message. The returned cursor stays on the original path, so a pointer costs two bytes there. A pointer that revisits a position, or more than 16 hops, raises. Resource records are walked the same way, which is what lets a compressed answer name resolve back to the question name.

`www.example.com` on the wire is:

```text
03 77 77 77  07 65 78 61 6d 70 6c 65  03 63 6f 6d  00
```

The analyzer keeps queries (QR bit clear) and ignores responses.

## Shannon entropy

For a buffer of `n` bytes with count `c_i` of byte `i`:

```text
p_i = c_i / n
H   = - Σ p_i log2(p_i)     over i with c_i > 0
```

`analyzer.shannon_entropy` uses that histogram. Empty input and a repeated single symbol are both 0. `"ab"` is exactly 1. `"abc"` is `log2(3)`. Thirty-two distinct bytes are exactly 5. Strings are measured as UTF-8; the labels in this project are ASCII, so that is the label itself.

The DNS rule uses the maximum per-label entropy and the maximum label length, not the entropy of the whole `qname`. A long random label glued to `.example.com` would look milder if the zone were mixed into the average. The zone is ordinary on purpose.

The anomalous label is built so its entropy does not depend on the seed. The alphabet has 36 symbols. The label has length 48: 12 symbols appear twice and 24 appear once. The seed only shuffles positions, and a shuffle does not change the histogram.

```text
H = - [ 12 · (2/48) · log2(2/48) + 24 · (1/48) · log2(1/48) ]
  = 0.5 · log2(24) + 0.5 · log2(48)
  ≈ 5.08496
```

Dictionary labels in the benign profile stay under 3 bits (`images` is six distinct letters, `log2(6) ≈ 2.585`) and under 8 characters (`example` is the longest). The rule requires both `H ≥ 4.0` and length `≥ 30`. Both margins are wide, which is why every seed separates. Lowering either threshold to zero makes the benign fixture alert; raising the entropy bar past about 5.085 makes the anomalous fixture go quiet. A test checks both directions, so a detector that ignores its parameters fails.

Query rate is `count / (t_last - t_first)` and is reported. It is not part of the rule. Both DNS fixtures use the same exponential gap distribution so rate cannot sneak in as a confounder.

## Inter-arrival time, CV, periodicity

For timestamps `t_0 ≤ t_1 ≤ … ≤ t_{n-1}` the gaps are `δ_i = t_{i+1} - t_i`.

```text
μ     = (1 / m) Σ δ_i                         m = n - 1
σ     = sqrt( Σ (δ_i - μ)^2 / (m - 1) )      sample standard deviation
CV    = σ / μ                                 when μ > 0, else infinity
```

Bessel's correction (`m - 1`) is what `statistics.stdev` uses. With one gap, `σ` is defined as 0.

A Poisson process has exponential gaps. An exponential random variable has variance equal to the square of its mean, so its CV is exactly 1. A sample of 63 gaps lands near 1 (the seed-42 benign flow is 0.9212). On 300 seeds of `poisson_timestamps` with 64 events, sample CV stayed inside 0.73 to 1.38 and the periodicity score stayed at or below 0.15.

The anomalous flow adds uniform jitter to a constant period `T = 10`:

```text
δ = T + U(-a, a)     a = 0.04 T
Var(U) = (2a)^2 / 12 = a^2 / 3
CV = (a / T) / sqrt(3) = 0.04 / sqrt(3) ≈ 0.0231
```

The seed-42 beacon CV is 0.0243. On 300 seeds of `jittered_timestamps` with the same length, sample CV stayed inside 0.018 to 0.027 and the periodicity score stayed at or above 0.61.

CV alone says the gaps are tight. The periodicity score asks whether those gaps agree with one period. `periodicity_score` builds a point-process autocorrelation:

1. Fewer than 8 timestamps scores 0. There is no stable lag yet.
2. If the gap standard deviation is below `1e-12` of the mean, the series is a perfect grid. Pearson's estimator divides by zero there, and the score is defined as 1. A 10-second grid returns CV 0 and periodicity 1.
3. Otherwise bin the timeline at width `median(δ) / 5`. `x_j` is 1 if bin `j` holds an event and 0 otherwise.
4. Let `k*` be the integer bin lag nearest the median gap. The normalized autocorrelation is

```text
ρ(k) = Σ_j (x_j - x̄) (x_{j+k} - x̄)  /  Σ_j (x_j - x̄)^2
```

The numerator stops `k` bins before the end. The denominator is the energy of the whole series. The score is the maximum of `ρ(k)` for `k` within two bins of `k*`, then clamped to `[0, 1]`. Negative correlation is not periodicity, so it contributes 0.

On seed 42 the Poisson flow scores 0.0704 and the jittered flow scores 0.7686. The rule sits in the gap between the ranges above: at least 30 packets, `CV ≤ 0.25`, and periodicity `≥ 0.40`. A flow must clear both bars. Widening the bars until the Poisson flow alerts is covered by a test.

The two UDP flows share source `10.0.0.2:41000` and destination `10.0.0.99:443`. Grouping is by the 5-tuple `(src ip, dst ip, src port, dst port, protocol)`. One-packet flows are omitted because they have no gap.

## TLS ClientHello

`build_client_hello` writes a handshake record:

```text
record:     type 0x16 | version 0x0301 | uint16 length
handshake:  type 0x01 | uint24 length
body:       legacy_version | random(32) | session_id | cipher_suites
            | compression_methods | extensions
```

The record version stays at TLS 1.0 (`0x0301`) for compatibility. The legacy client version in the fixtures is TLS 1.2 (`0x0303`). TLS 1.3 is announced inside `supported_versions` (extension 43) as `0x0304`. JA3 reads the legacy field. JA4 prefers the highest non-GREASE `supported_versions` entry and falls back to the legacy field. The record version is ignored by both, which matches the published rules.

Extension bodies we generate are structurally valid: SNI, supported_groups, ec_point_formats, signature_algorithms, ALPN, supported_versions, a placeholder key_share, an empty OCSP status_request, an empty renegotiation_info, and psk_key_exchange_modes. The key_share bytes are a 32-byte placeholder shaped like an X25519 share. Nothing performs a handshake.

The browser extension order, which JA3 keeps, is:

```text
SNI, extended_master_secret, renegotiation_info, supported_groups,
ec_point_formats, session_ticket, ALPN, status_request,
signature_algorithms, key_share, psk_key_exchange_modes, supported_versions
```

## JA3

`analyzer.ja3_string` builds the Salesforce string. Five decimal fields, commas between fields, hyphens inside a field, wire order preserved, GREASE removed:

```text
TLSVersion,Ciphers,Extensions,EllipticCurves,ECPointFormats
```

Missing curves or point formats stay empty and the commas remain. A ClientHello with no extensions ends in `,,,`.

The browser baseline on every seed is:

```text
771,4865-4866-4867-49196-49195-49200-49199-156-157-47-53,0-23-65281-10-11-35-16-5-13-51-45-43,29-23-24,0
```

MD5 of that ASCII string, with no trailing newline, is `a66faa65595c2e3299e9bb7f77466f82`.

The anomalous profile is:

```text
771,4-5-10-47-53,11-5,,0
```

MD5 `15cab945df2879e86d27f9cf887d6fcd`.

Published vectors the tests rebuild from fields, then hash with `hashlib` rather than with `ja3_hash`:

```text
769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0
  → ada70206e40642a3e4461f35503241d5

769,4-5-10-9-100-98-3-6-19-18-99,,,
  → de350869b8c85de67a350c8d186f11e6

771,4865-4866-4867-49195-49199,0-10-11-13-16-43-45-51,29-23-24,0
  → 0c55049b7c3967e9b529134ee3c1bcc7
```

MD5 is the published JA3 step. It is an identifier, not a security control.

## JA4

`analyzer.ja4_parts` follows the FoxIO JA4 layout for a TCP ClientHello. The fingerprint is `a_b_c`.

Section `a` is readable:

```text
protocol | version | sni | cipher count | extension count | alpn
```

- Protocol is `t` for the TCP hellos this project builds (`q` QUIC and `d` DTLS are accepted by the function).
- Version is the highest non-GREASE `supported_versions` value, else the legacy version: `0x0304 → 13`, `0x0303 → 12`, `0x0302 → 11`, `0x0301 → 10`.
- SNI present → `d`, absent → `i`.
- Counts are two digits, capped at 99. GREASE is not counted. The extension count includes SNI and ALPN.
- ALPN is the first and last ASCII alphanumeric byte of the first protocol (`h2` → `h2`, `http/1.1` → `h1`). A single character is repeated. If either end is not alphanumeric, the token is the first and last character of the protocol's lowercase hex (`0xAB 0xCD` → `ad`). Empty or missing ALPN is `00`.

Section `b` is the first 12 hex characters of SHA-256 over the ciphers sorted as lowercase 4-digit hex, comma-separated. GREASE is dropped. An empty list is the literal `000000000000`, not the hash of an empty string.

Section `c` sorts extension types the same way, drops GREASE, SNI (`0000`), and ALPN (`0010`), then appends `_` and the signature algorithms in wire order when any exist. SHA-256, first 12 hex characters. No signature algorithms means the extension list is hashed with no underscore. An empty sorted extension list is `000000000000`.

The FoxIO worked example is a test vector:

```text
ciphers, sorted:
  002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9
  → 8daaf6152771

extensions plus signature algorithms:
  0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601
  → e5627efa2ab1

fingerprint:
  t13d1516h2_8daaf6152771_e5627efa2ab1
```

The same extensions with the signature algorithms removed hash to `6d807ffa2a79`.

Our browser profile is `t13d1112h2_da45bb068dee_0988277d4e88` (11 ciphers, 12 extensions, ALPN `h2`, TLS 1.3, SNI present). The anomalous profile is `t12i050200_81fd9d5f6ae4_1c37f85ffb4f` (TLS 1.2, no SNI, 5 ciphers, 2 extensions, no ALPN).

## GREASE

RFC 8701 reserves codepoints whose low nibble of each byte is `0xA`: `0x0a0a`, `0x1a1a`, … `0xfafa`. `is_grease` tests `(value & 0x0F0F) == 0x0A0A`. Clients insert them so a peer that rejects unknown values fails immediately. They move, so a fingerprint that keeps them changes every connection.

JA3 and JA4 both drop them from ciphers, extensions, groups, versions, and signature algorithms. The greased fixture inserts cipher `0x1A1A`, extension `0x3A3A`, group `0xBABA`, and supported version `0x7A7A` into the browser profile. After the filter, its JA3 string and JA4 fingerprint equal the clean profile. The TLS rule compares both fingerprints to that baseline, so the greased fixture is a true negative and the legacy profile is a true positive. Forgetting the filter would turn the greased fixture into a false positive, which the corpus test would catch.

## Confusion matrix

`verifier.verify_corpus` reads `manifest.json`, dissects each PCAP, and runs rules whose `family` matches the case.

```text
alert \ label     anomalous     benign
alert             TP            FP
no alert          FN            TN
```

```text
precision = TP / (TP + FP)     0 when the denominator is 0
recall    = TP / (TP + FN)     0 when the denominator is 0
F1        = 2 · precision · recall / (precision + recall)
```

F1 is the harmonic mean of precision and recall. The empty-denominator cases return 0 so a corpus with no alerts does not divide by zero. A known cell check: TP 2, FP 2, FN 0 gives precision 0.5, recall 1, F1 `2/3`.

The seed-42 corpus has three anomalous cases and four benign cases. The demo reports TP 3, FP 0, TN 4, FN 0, and F1 1. That is the rules agreeing with the labels, not a hard-coded matrix. The tests also push the DNS and beacon thresholds to both sides of the populations and require the alert bit to flip.

Rule files are `key: value` records. `#` comments hold the measurement the threshold came from. The loader lives in `verifier.load_rules`. `GREASEPROOF_RULES` overrides the directory; otherwise a source checkout finds `rules/` next to `src/`.

## References

- Libpcap file format: <https://wiki.wireshark.org/Development/LibpcapFileFormat>
- RFC 791 (IPv4), RFC 768 (UDP), RFC 793 (TCP)
- RFC 1071 (internet checksum)
- RFC 1035 (DNS)
- RFC 8446 (TLS 1.3), RFC 6066 (SNI and ALPN)
- RFC 8701 (GREASE)
- JA3: <https://github.com/salesforce/ja3>
- JA4: <https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md>
