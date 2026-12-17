"""Corpus determinism and confusion-matrix assertions."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path

from greaseproof.analyzer import analyze_packets
from greaseproof.pcap import pcap_bytes
from greaseproof.scenarios import build_corpus, write_corpus
from greaseproof.verifier import (
    confusion_metrics,
    format_json,
    format_markdown,
    format_text,
    load_rules,
    rule_matches,
    verify_corpus,
    browser_baseline,
)


def test_confusion_metrics_and_empty_denominators() -> None:
    precision, recall, f1 = confusion_metrics(2, 2, 5, 0)
    assert precision == 0.5
    assert recall == 1.0
    assert f1 == 2 / 3
    assert confusion_metrics(0, 0, 0, 0) == (0.0, 0.0, 0.0)


def test_corpus_is_byte_for_byte_deterministic(tmp_path: Path) -> None:
    first = tmp_path / "a"
    second = tmp_path / "b"
    other = tmp_path / "c"
    write_corpus(first, 42)
    write_corpus(second, 42)
    write_corpus(other, 99)
    names = sorted(path.name for path in first.glob("*.pcap"))
    assert names
    for name in names:
        assert (first / name).read_bytes() == (second / name).read_bytes()
        assert (first / name).read_bytes() != (other / name).read_bytes()
    left = json.loads((first / "manifest.json").read_text(encoding="utf-8"))
    right = json.loads((second / "manifest.json").read_text(encoding="utf-8"))
    assert left == right
    assert left["seed"] == 42
    assert {case["label"] for case in left["cases"]} == {"benign", "anomalous"}


def test_seed_42_corpus_sha256_is_stable() -> None:
    """Lock the seed-42 bytes. A formatting change in the codec should fail here."""
    digest = hashlib.sha256()
    for case in build_corpus(42):
        digest.update(case.filename.encode())
        digest.update(pcap_bytes(list(case.packets)))
    assert digest.hexdigest() == _SEED_42_CORPUS_SHA256


def test_verifier_confusion_matrix_is_perfect(tmp_path: Path) -> None:
    for seed in (1, 42):
        corpus = tmp_path / f"seed-{seed}"
        write_corpus(corpus, seed)
        report = verify_corpus(corpus)
        assert report.seed == seed
        assert (report.tp, report.fp, report.tn, report.fn) == (3, 0, 4, 0)
        assert report.precision == 1.0
        assert report.recall == 1.0
        assert report.f1 == 1.0
        outcomes = {case.file: case.outcome for case in report.cases}
        assert outcomes["anomalous_dns.pcap"] == "TP"
        assert outcomes["benign_dns.pcap"] == "TN"
        assert outcomes["anomalous_beacon.pcap"] == "TP"
        assert outcomes["benign_poisson.pcap"] == "TN"
        assert outcomes["anomalous_tls.pcap"] == "TP"
        assert outcomes["benign_tls.pcap"] == "TN"
        assert outcomes["benign_tls_grease.pcap"] == "TN"
        text = format_text(report)
        markdown = format_markdown(report)
        payload = json.loads(format_json(report))
        assert "F1 1.0000" in text
        assert "| 3 | 0 | 4 | 0 | 1.0000 | 1.0000 | 1.0000 |" in markdown
        assert payload["f1"] == 1.0
        assert payload["fp"] == 0 and payload["fn"] == 0


def test_thresholds_are_what_separate_the_classes() -> None:
    rules = {rule.detector: rule for rule in load_rules()}
    cases = {case.filename: case for case in build_corpus(42)}
    benign_dns = analyze_packets(list(cases["benign_dns.pcap"].packets))
    anomalous_dns = analyze_packets(list(cases["anomalous_dns.pcap"].packets))
    dns_rule = rules["dns_entropy"]
    baseline = browser_baseline()
    assert rule_matches(dns_rule, anomalous_dns, baseline)
    assert not rule_matches(dns_rule, benign_dns, baseline)

    always = replace(dns_rule, params={"min_label_entropy": 0.0, "min_label_length": 0})
    never = replace(dns_rule, params={"min_label_entropy": 6.0, "min_label_length": 30})
    assert rule_matches(always, benign_dns, baseline)
    assert not rule_matches(never, anomalous_dns, baseline)

    benign_beacon = analyze_packets(list(cases["benign_poisson.pcap"].packets))
    anomalous_beacon = analyze_packets(list(cases["anomalous_beacon.pcap"].packets))
    beacon_rule = rules["beacon_periodicity"]
    assert rule_matches(beacon_rule, anomalous_beacon, baseline)
    assert not rule_matches(beacon_rule, benign_beacon, baseline)
    loose_beacon = replace(
        beacon_rule,
        params={"min_packets": 2, "max_cv": 2.0, "min_periodicity": 0.0},
    )
    assert rule_matches(loose_beacon, benign_beacon, baseline)

    benign_tls = analyze_packets(list(cases["benign_tls_grease.pcap"].packets))
    anomalous_tls = analyze_packets(list(cases["anomalous_tls.pcap"].packets))
    tls_rule = rules["tls_baseline"]
    assert not rule_matches(tls_rule, benign_tls, baseline)
    assert rule_matches(tls_rule, anomalous_tls, baseline)
    assert benign_tls.tls.hellos[0].ja3 != anomalous_tls.tls.hellos[0].ja3
    assert benign_tls.tls.hellos[0].ja4 != anomalous_tls.tls.hellos[0].ja4


# SHA-256 over the seed-42 filenames and PCAP bytes, in corpus order.
# Update this only when the codec or scenario bytes change on purpose.
_SEED_42_CORPUS_SHA256 = "97bb201d86bd81c481980066135d1269e9b4860bf5e02960d99a30d170aa5b93"
