# Contributing

A change to greaseproof is three pieces that have to agree: a seeded PCAP pair, a rule that separates the pair, and a test that the benign baseline stays silent.

Python 3.11 or newer. The package has no runtime dependencies. pytest is the only dev dependency.

```bash
python3 -m pip install -e ".[dev]"
python3 -m pytest
python3 -m greaseproof demo
```

`python3 -m greaseproof demo` uses seed 42. The confusion matrix must print `F1 1.0000` with `FP 0`.

## Scenario

Add the fixture in `src/greaseproof/scenarios.py`. `build_corpus(seed)` constructs one `random.Random(seed)` and one IP-identification counter, then returns `ScenarioCase` values in a fixed order. `write_corpus` writes those packets and `manifest.json`. Do not check in a hand-built PCAP.

Each case needs a filename, a label (`benign` or `anomalous`), a family (`dns`, `beacon`, `tls`, or a new family string), a description, and packets built with the codec in `pcap.py`.

Ship a benign baseline and an anomalous twin. Change the signal under test and leave the rest aligned, the way `benign_poisson.pcap` and `anomalous_beacon.pcap` share a 5-tuple and the inert `LABS` payload and differ only in inter-arrival times.

Draw every varying byte from that `Random` instance. Timestamps are offsets from `EPOCH` (`1700000000`), then converted by `_stamp`. The generator does not open a socket. Payloads stay ordinary protocol fields or short inert markers.

A family the analyzer does not already score needs a measurement in `analyzer.py` and a detail line in `verifier._detail`. A new `detector` name needs a branch in `rule_matches`; an unknown detector raises `ValueError`.

## Rule

Add `rules/<name>.rule`. The verifier loads every `*.rule` file (`GREASEPROOF_RULES` overrides the directory). `#` comments are the design note: state the benign range, the anomalous range, and why the threshold sits in the gap. See `rules/beacon_periodicity.rule`.

Required fields are `id`, `family`, and `detector`. `title`, `level`, and `description` are metadata. Every other `key: value` line becomes a parameter. Integers and floats are parsed as numbers.

`family` must equal the scenario family's string. `verify_corpus` runs a rule only on cases of that family. A case is a positive when its label is `anomalous`. An alert on a benign case is a false positive.

Detectors shipped today:

| Detector | Parameters | Fires when |
| --- | --- | --- |
| `dns_entropy` | `min_label_entropy`, `min_label_length` | Longest label clears both floors |
| `beacon_periodicity` | `min_packets`, `max_cv`, `min_periodicity` | A flow clears packet count, CV, and periodicity together |
| `tls_baseline` | `baseline: browser` | A ClientHello JA3 or JA4 differs from the synthetic browser profile after GREASE removal |

## Tests

Assert the benign case does not match, and that a threshold loose enough to catch it would be rejected. `tests/test_verifier.py` already does this for the three shipped rules in `test_thresholds_are_what_separate_the_classes`.

`test_verifier_confusion_matrix_is_perfect` locks the matrix at TP 3, FP 0, TN 4, FN 0 for seeds 1 and 42. Adding one benign case and one anomalous case changes those counts. FP stays 0.

`_SEED_42_CORPUS_SHA256` locks the seed-42 filenames and PCAP bytes. Update that digest only when the codec or the scenario bytes change on purpose.

Run both commands before opening a pull request:

```bash
python3 -m pytest
python3 -m greaseproof demo
```

Leave `dependencies` in `pyproject.toml` empty. pytest stays under `[project.optional-dependencies] dev`.

Generated captures are synthetic. Reporting a vulnerability is covered in [SECURITY.md](SECURITY.md).
