"""Shannon entropy and inter-arrival periodicity."""

from __future__ import annotations

import math
import random

import pytest

from greaseproof.analyzer import analyze_packets, interarrival_statistics, shannon_entropy
from greaseproof.pcap import dissect_packet
from greaseproof.scenarios import (
    ANOMALOUS_LABEL_LENGTH,
    BENIGN_LABELS,
    BENIGN_ZONES,
    anomalous_label,
    build_corpus,
    jittered_timestamps,
    poisson_timestamps,
)


def test_shannon_entropy_edges() -> None:
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("ab") == pytest.approx(1.0)
    assert shannon_entropy("ab" * 50) == pytest.approx(1.0)
    assert shannon_entropy("abc") == pytest.approx(math.log2(3))
    assert shannon_entropy(bytes(range(32))) == pytest.approx(5.0)


def test_anomalous_label_entropy_is_constant_across_seeds() -> None:
    expected = 0.5 * (math.log2(24) + math.log2(48))
    entropies = set()
    for seed in range(16):
        label = anomalous_label(random.Random(seed))
        assert len(label) == ANOMALOUS_LABEL_LENGTH
        assert len(set(label)) == 36
        entropies.add(shannon_entropy(label))
    assert len(entropies) == 1
    assert entropies.pop() == pytest.approx(expected)
    assert expected > 5.0


def test_benign_dictionary_stays_below_the_dns_rule() -> None:
    for label in BENIGN_LABELS + BENIGN_ZONES:
        assert len(label.split(".")[0]) < 16
        assert shannon_entropy(label.split(".")[0]) < 3.5


def test_perfect_grid_is_periodic_and_poisson_is_not() -> None:
    grid = [index * 10.0 for index in range(20)]
    perfect = interarrival_statistics(grid)
    assert perfect.mean == pytest.approx(10.0)
    assert perfect.stdev == pytest.approx(0.0)
    assert perfect.cv == pytest.approx(0.0)
    assert perfect.periodicity == pytest.approx(1.0)

    short = interarrival_statistics([0.0, 1.0, 2.0])
    assert short.periodicity == 0.0

    empty = interarrival_statistics([1.0])
    assert math.isinf(empty.cv)
    assert empty.periodicity == 0.0


def test_documented_ranges_hold_across_300_seeds() -> None:
    """Lock the ranges quoted in docs/ARCHITECTURE_AND_MATH.md."""
    for seed in range(300):
        poisson = interarrival_statistics(poisson_timestamps(random.Random(seed), 64, 1.0))
        beacon = interarrival_statistics(
            jittered_timestamps(random.Random(seed), 64, 10.0, 0.04)
        )
        assert 0.73 <= poisson.cv <= 1.38
        assert poisson.periodicity <= 0.15
        assert 0.018 <= beacon.cv <= 0.027
        assert beacon.periodicity >= 0.61


def test_jittered_beacons_separate_from_poisson_baselines() -> None:
    for seed in range(20):
        poisson = interarrival_statistics(poisson_timestamps(random.Random(seed), 64, 1.0))
        beacon = interarrival_statistics(
            jittered_timestamps(random.Random(seed), 64, 10.0, 0.04)
        )
        assert poisson.cv >= 0.6
        assert beacon.cv <= 0.05
        assert poisson.periodicity <= 0.25
        assert beacon.periodicity >= 0.50
        assert beacon.periodicity - poisson.periodicity >= 0.30


def test_corpus_timing_and_dns_margins() -> None:
    for seed in (0, 7, 42):
        cases = {case.filename: case for case in build_corpus(seed)}
        benign_dns = analyze_packets(list(cases["benign_dns.pcap"].packets)).dns
        anomalous_dns = analyze_packets(list(cases["anomalous_dns.pcap"].packets)).dns
        assert benign_dns.max_label_length < 16
        assert benign_dns.max_label_entropy < 3.5
        assert anomalous_dns.max_label_length == 48
        assert anomalous_dns.max_label_entropy == pytest.approx(0.5 * (math.log2(24) + math.log2(48)))
        assert anomalous_dns.query_count == benign_dns.query_count == 24

        benign_flow = analyze_packets(list(cases["benign_poisson.pcap"].packets)).beacon.flows[0]
        beacon_flow = analyze_packets(list(cases["anomalous_beacon.pcap"].packets)).beacon.flows[0]
        assert benign_flow.packets == beacon_flow.packets == 64
        assert benign_flow.src_port == beacon_flow.src_port == 41000
        assert benign_flow.cv >= 0.6
        assert beacon_flow.cv <= 0.05
        assert benign_flow.periodicity <= 0.25
        assert beacon_flow.periodicity >= 0.50
        # Same 5-tuple shape: the only structural difference is timing.
        assert (benign_flow.src_ip, benign_flow.dst_ip, benign_flow.dst_port, benign_flow.protocol) == (
            beacon_flow.src_ip,
            beacon_flow.dst_ip,
            beacon_flow.dst_port,
            beacon_flow.protocol,
        )
        assert dissect_packet(cases["anomalous_beacon.pcap"].packets[0]).udp is not None
