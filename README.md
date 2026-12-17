# greaseproof

[![CI](https://github.com/AlborzNazari/greaseproof/actions/workflows/ci.yml/badge.svg)](https://github.com/AlborzNazari/greaseproof/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![Zero runtime dependencies](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen)](pyproject.toml)
[![MIT License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Detection engineers write rules for odd traffic shapes: DNS names that look algorithmically generated, flows whose gaps are too regular, TLS ClientHellos that do not look like a browser. Trying those rules usually means replaying a noisy capture or waiting for production. **[greaseproof](https://github.com/AlborzNazari/greaseproof)** turns that check into a unit test.

The name is two claims at once:

- **GREASE-proof fingerprints.** JA3 and JA4 are taken from raw ClientHello bytes after GREASE codepoints are removed, so a browser-shaped hello and the same hello with GREASE inserted hash to one fingerprint.
- **False-positive-proof detection-as-code.** Seeded benign and anomalous PCAPs are byte-for-byte reproducible. Rules run on both, and the confusion matrix shows whether a benign fixture leaked through.

Zero runtime dependencies. The standard library builds every frame, parses it back, and does the math. Give it a seed and it writes the corpus in process. It does not open a socket.

```bash
python3 -m pip install -e ".[dev]"
python3 -m greaseproof demo
```

## Pipeline

```mermaid
flowchart LR
  seed[Seed] --> scenarios[scenarios.py]
  scenarios --> codec[pcap.py]
  codec --> corpus[Labeled PCAP corpus]
  corpus --> analyzer[analyzer.py]
  rules[rules/*.rule] --> verifier[verifier.py]
  analyzer --> verifier
  verifier --> report[TP FP TN FN and F1]
```

| Module | Job |
| --- | --- |
| `pcap.py` | Classic PCAP, Ethernet, IPv4, UDP, TCP, DNS, TLS ClientHello |
| `scenarios.py` | Seeded benign and anomalous fixtures |
| `analyzer.py` | Shannon entropy, inter-arrival periodicity, JA3, JA4 |
| `verifier.py` | Rule runner and confusion matrix |
| `rules/` | Thresholds, with the reason for each number in comments |

The binary layouts and the statistics are derived in [docs/ARCHITECTURE_AND_MATH.md](docs/ARCHITECTURE_AND_MATH.md).

## Commands

```bash
python3 -m greaseproof demo
python3 -m greaseproof generate --out ./artifacts --seed 42
python3 -m greaseproof analyze ./artifacts/anomalous_dns.pcap
python3 -m greaseproof verify --corpus ./artifacts
```

`verify` prints a terminal table, Markdown, and JSON. `--report-dir` also writes `report.md` and `report.json`. `analyze --format json` prints the signal object.

`make test`, `make demo`, and `make verify` wrap the same commands.

## Sample output

A representative `python3 -m greaseproof demo` for seed 42. The signal values are fixed by the seed. The elapsed time is just that run:

```text
greaseproof demo  seed=42  fixtures=7  packets=206  11ms

DNS entropy
  benign_dns.pcap          max_H  2.5850  max_len  7  alert no
  anomalous_dns.pcap       max_H  5.0850  max_len 48  alert YES

Beacon timing
  benign_poisson.pcap      cv  0.9212  periodicity  0.0704  alert no
  anomalous_beacon.pcap    cv  0.0243  periodicity  0.7686  alert YES

TLS ClientHello
  benign_tls.pcap          ja3 a66faa65595c2e3299e9bb7f77466f82  ja4 t13d1112h2_da45bb068dee_0988277d4e88  alert no
  benign_tls_grease.pcap   ja3 a66faa65595c2e3299e9bb7f77466f82  ja4 t13d1112h2_da45bb068dee_0988277d4e88  alert no
  anomalous_tls.pcap       ja3 15cab945df2879e86d27f9cf887d6fcd  ja4 t12i050200_81fd9d5f6ae4_1c37f85ffb4f  alert YES

Confusion matrix
  TP   3   FP   0   TN   4   FN   0   Precision 1.0000   Recall 1.0000   F1 1.0000
```

The greased ClientHello carries extra GREASE values and still shares the browser JA3 and JA4. That is the filter doing its job. The Poisson flow and the jittered flow use the same 5-tuple and the same inert payload; only the gaps differ.

## What each rule is looking at

| Fixture pair | Signal | Benign | Anomalous |
| --- | --- | --- | --- |
| DNS | Longest label's Shannon entropy and length | Dictionary name, under 3 bits, under 8 characters | Balanced 48-character label, about 5.085 bits |
| Beacon | Sample CV and normalized autocorrelation of one flow | Exponential gaps, CV near 1 | 10 s period, ±4% jitter, CV near 0.02 |
| TLS | JA3 and JA4 after GREASE removal | Browser-shaped TLS 1.3 ClientHello | TLS 1.2, short legacy cipher list, no SNI, no ALPN |

A case is positive when its manifest label is `anomalous`. A rule only sees cases of its own family. The matrix above is 3 hits and 4 correct rejects.

## Layout

```text
src/greaseproof/    packet codec, scenarios, signals, verifier, CLI
rules/             detection records and the notes for their thresholds
tests/             determinism, checksums, entropy, periodicity, JA3/JA4, F1
docs/              layouts and derivations
```

## Tests and container

```bash
python3 -m pytest
docker build -t greaseproof .
docker run --rm greaseproof
```

The image uses `mirror.gcr.io/library/python:3.11-slim` and runs as a non-root user. Runtime dependencies: none. Python 3.11 or newer. Dev dependency: pytest.

Source: <https://github.com/AlborzNazari/greaseproof>

## License

MIT. See [LICENSE](LICENSE).

Contributing notes are in [CONTRIBUTING.md](CONTRIBUTING.md). Vulnerability reports go through [SECURITY.md](SECURITY.md).
