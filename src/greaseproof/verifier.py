"""Detection-as-code checks over a labeled PCAP corpus.

Rules live in ``rules/*.rule``. Each case in ``manifest.json`` is scored by
the rules of its family. A case is a positive when its label is
``anomalous``. The alert decision is whether any applicable rule matches.
The four confusion-matrix cells and precision, recall, and F1 follow from
those two bits.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from greaseproof.analyzer import Analysis, analyze_file, ja3_hash, ja4_fingerprint
from greaseproof.pcap import parse_client_hello
from greaseproof.scenarios import render_client_hello

_METADATA = {"id", "title", "family", "detector", "level", "description"}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    family: str
    detector: str
    level: str
    description: str
    params: dict[str, float | int | str]
    source: str


@dataclass(frozen=True)
class CaseResult:
    file: str
    family: str
    label: str
    alert: bool
    rule_ids: tuple[str, ...]
    detail: str

    @property
    def outcome(self) -> str:
        anomalous = self.label == "anomalous"
        if anomalous and self.alert:
            return "TP"
        if anomalous and not self.alert:
            return "FN"
        if self.alert:
            return "FP"
        return "TN"


@dataclass(frozen=True)
class VerificationReport:
    seed: int | None
    cases: tuple[CaseResult, ...]
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    recall: float
    f1: float


def confusion_metrics(tp: int, fp: int, tn: int, fn: int) -> tuple[float, float, float]:
    """Precision, recall, and F1. Empty denominators yield 0."""
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    if precision + recall == 0:
        return precision, recall, 0.0
    f1 = 2 * precision * recall / (precision + recall)
    return precision, recall, f1


def discover_rules_dir() -> Path:
    """Locate ``rules/``.

    ``GREASEPROOF_RULES`` wins. Otherwise the directory next to a source
    checkout is used, then ``./rules``.
    """
    override = os.environ.get("GREASEPROOF_RULES")
    if override:
        return Path(override)
    checkout = Path(__file__).resolve().parents[2] / "rules"
    if checkout.is_dir():
        return checkout
    local = Path.cwd() / "rules"
    if local.is_dir():
        return local
    raise FileNotFoundError("could not find a rules directory; set GREASEPROOF_RULES")


def _parse_value(raw: str) -> float | int | str:
    try:
        if any(mark in raw for mark in (".", "e", "E")):
            return float(raw)
        return int(raw)
    except ValueError:
        return raw


def parse_rule(text: str, source: str) -> Rule:
    """Parse one rule file. ``#`` comments and blank lines are ignored."""
    fields: dict[str, str] = {}
    for line_number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if ":" not in stripped:
            raise ValueError(f"{source}:{line_number}: expected 'key: value'")
        key, value = stripped.split(":", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            raise ValueError(f"{source}:{line_number}: empty key")
        if key in fields:
            raise ValueError(f"{source}:{line_number}: duplicate key {key}")
        fields[key] = value
    missing = [key for key in ("id", "family", "detector") if key not in fields]
    if missing:
        raise ValueError(f"{source}: missing {', '.join(missing)}")
    params = {key: _parse_value(value) for key, value in fields.items() if key not in _METADATA}
    return Rule(
        id=fields["id"],
        title=fields.get("title", fields["id"]),
        family=fields["family"],
        detector=fields["detector"],
        level=fields.get("level", "medium"),
        description=fields.get("description", ""),
        params=params,
        source=source,
    )


def load_rules(path: Path | None = None) -> list[Rule]:
    """Load every ``*.rule`` file in ``path`` (or the discovered rules directory)."""
    directory = path if path is not None else discover_rules_dir()
    files = sorted(directory.glob("*.rule"))
    if not files:
        raise FileNotFoundError(f"no .rule files in {directory}")
    rules = [parse_rule(file.read_text(encoding="utf-8"), file.name) for file in files]
    ids = [rule.id for rule in rules]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate rule id")
    return rules


def browser_baseline() -> tuple[str, str]:
    """JA3 hash and JA4 fingerprint of the synthetic browser profile."""
    record = render_client_hello(
        "browser",
        random_bytes=bytes(32),
        session_id=bytes(32),
        grease=False,
    )
    hello = parse_client_hello(record)
    return ja3_hash(hello), ja4_fingerprint(hello)


def _require(rule: Rule, *keys: str) -> None:
    missing = [key for key in keys if key not in rule.params]
    if missing:
        raise ValueError(f"rule {rule.id} missing {', '.join(missing)}")


def rule_matches(rule: Rule, analysis: Analysis, baseline: tuple[str, str]) -> bool:
    """Return True when ``rule`` fires on ``analysis``."""
    if rule.detector == "dns_entropy":
        _require(rule, "min_label_entropy", "min_label_length")
        return (
            analysis.dns.max_label_entropy >= float(rule.params["min_label_entropy"])
            and analysis.dns.max_label_length >= int(rule.params["min_label_length"])
        )
    if rule.detector == "beacon_periodicity":
        _require(rule, "min_packets", "max_cv", "min_periodicity")
        min_packets = int(rule.params["min_packets"])
        max_cv = float(rule.params["max_cv"])
        min_periodicity = float(rule.params["min_periodicity"])
        return any(
            flow.packets >= min_packets and flow.cv <= max_cv and flow.periodicity >= min_periodicity
            for flow in analysis.beacon.flows
        )
    if rule.detector == "tls_baseline":
        _require(rule, "baseline")
        if rule.params["baseline"] != "browser":
            raise ValueError(f"rule {rule.id} has an unknown TLS baseline")
        base_ja3, base_ja4 = baseline
        return any(hello.ja3 != base_ja3 or hello.ja4 != base_ja4 for hello in analysis.tls.hellos)
    raise ValueError(f"rule {rule.id} has unknown detector {rule.detector!r}")


def _detail(family: str, analysis: Analysis) -> str:
    if family == "dns":
        dns = analysis.dns
        return (
            f"max_label_entropy={dns.max_label_entropy:.4f} "
            f"max_label_length={dns.max_label_length} queries={dns.query_count}"
        )
    if family == "beacon":
        if not analysis.beacon.flows:
            return "flows=0"
        flow = max(analysis.beacon.flows, key=lambda item: item.packets)
        return (
            f"cv={flow.cv:.4f} periodicity={flow.periodicity:.4f} "
            f"packets={flow.packets} mean_iat={flow.mean_iat:.4f}"
        )
    if family == "tls":
        if not analysis.tls.hellos:
            return "client_hellos=0"
        hello = analysis.tls.hellos[0]
        return f"client_hellos={len(analysis.tls.hellos)} ja3={hello.ja3} ja4={hello.ja4}"
    return ""


def verify_corpus(corpus: Path, rules_dir: Path | None = None) -> VerificationReport:
    """Score every manifest case and return the confusion matrix."""
    manifest_path = corpus / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    rules = load_rules(rules_dir)
    baseline = browser_baseline()
    results: list[CaseResult] = []
    for entry in manifest["cases"]:
        label = entry["label"]
        if label not in {"benign", "anomalous"}:
            raise ValueError(f"unknown label {label!r} for {entry['file']}")
        analysis = analyze_file(corpus / entry["file"])
        fired = tuple(
            rule.id
            for rule in rules
            if rule.family == entry["family"] and rule_matches(rule, analysis, baseline)
        )
        results.append(
            CaseResult(
                file=entry["file"],
                family=entry["family"],
                label=label,
                alert=bool(fired),
                rule_ids=fired,
                detail=_detail(entry["family"], analysis),
            )
        )
    outcomes = [result.outcome for result in results]
    tp = outcomes.count("TP")
    fp = outcomes.count("FP")
    tn = outcomes.count("TN")
    fn = outcomes.count("FN")
    precision, recall, f1 = confusion_metrics(tp, fp, tn, fn)
    seed = manifest.get("seed")
    return VerificationReport(
        seed=seed if isinstance(seed, int) else None,
        cases=tuple(results),
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=precision,
        recall=recall,
        f1=f1,
    )


def report_to_dict(report: VerificationReport) -> dict[str, object]:
    """JSON-ready confusion matrix and per-case outcomes."""
    return {
        "seed": report.seed,
        "tp": report.tp,
        "fp": report.fp,
        "tn": report.tn,
        "fn": report.fn,
        "precision": round(report.precision, 6),
        "recall": round(report.recall, 6),
        "f1": round(report.f1, 6),
        "cases": [
            {
                "file": case.file,
                "family": case.family,
                "label": case.label,
                "alert": case.alert,
                "outcome": case.outcome,
                "rule_ids": list(case.rule_ids),
                "detail": case.detail,
            }
            for case in report.cases
        ],
    }


def format_text(report: VerificationReport) -> str:
    """Terminal table plus the confusion-matrix line."""
    headers = ("file", "family", "label", "alert", "result")
    rows = [
        (case.file, case.family, case.label, "YES" if case.alert else "no", case.outcome)
        for case in report.cases
    ]
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))

    def render(cells: tuple[str, ...]) -> str:
        return "  ".join(cell.ljust(widths[index]) for index, cell in enumerate(cells))

    lines = [
        f"greaseproof verify  seed={report.seed}  cases={len(report.cases)}",
        "",
        render(headers),
        render(tuple("-" * width for width in widths)),
    ]
    lines.extend(render(row) for row in rows)
    lines.append("")
    lines.append(
        f"TP {report.tp:>3}   FP {report.fp:>3}   TN {report.tn:>3}   FN {report.fn:>3}   "
        f"Precision {report.precision:.4f}   Recall {report.recall:.4f}   F1 {report.f1:.4f}"
    )
    return "\n".join(lines)


def format_markdown(report: VerificationReport) -> str:
    """Markdown report with a case table and a confusion matrix."""
    lines = [
        "# greaseproof verification",
        "",
        f"Seed: {report.seed}",
        "",
        "| File | Family | Label | Alert | Result | Detail |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for case in report.cases:
        alert = "yes" if case.alert else "no"
        lines.append(
            f"| {case.file} | {case.family} | {case.label} | {alert} | {case.outcome} | {case.detail} |"
        )
    lines.extend(
        [
            "",
            "## Confusion matrix",
            "",
            "| TP | FP | TN | FN | Precision | Recall | F1 |",
            "| --- | --- | --- | --- | --- | --- | --- |",
            (
                f"| {report.tp} | {report.fp} | {report.tn} | {report.fn} | "
                f"{report.precision:.4f} | {report.recall:.4f} | {report.f1:.4f} |"
            ),
            "",
        ]
    )
    return "\n".join(lines)


def format_json(report: VerificationReport) -> str:
    """Pretty-printed JSON confusion matrix."""
    return json.dumps(report_to_dict(report), indent=2) + "\n"
