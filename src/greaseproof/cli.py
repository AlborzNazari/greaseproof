"""Command line for generating fixtures, analyzing a PCAP, and verifying rules."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path

from greaseproof.analyzer import Analysis, analysis_to_dict, analyze_file
from greaseproof.scenarios import ScenarioCase, write_corpus
from greaseproof.verifier import (
    VerificationReport,
    format_json,
    format_markdown,
    format_text,
    verify_corpus,
)


def _print_analysis(analysis: Analysis) -> None:
    dns = analysis.dns
    print(f"packets {analysis.packet_count}")
    print()
    print("DNS")
    print(
        f"  queries {dns.query_count}  rate {dns.query_rate:.4f}/s  "
        f"mean_qname_H {dns.mean_qname_entropy:.4f}  "
        f"max_label_H {dns.max_label_entropy:.4f}  max_label_len {dns.max_label_length}"
    )
    for query in dns.queries[:8]:
        print(f"    {query}")
    if len(dns.queries) > 8:
        print(f"    … {len(dns.queries) - 8} more")
    print()
    print("Beacon")
    if not analysis.beacon.flows:
        print("  no multi-packet flows")
    for flow in analysis.beacon.flows:
        print(
            f"  {flow.protocol} {flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port}  "
            f"n={flow.packets}  mean_iat={flow.mean_iat:.4f}s  cv={flow.cv:.4f}  "
            f"periodicity={flow.periodicity:.4f}"
        )
    print()
    print("TLS ClientHello")
    if not analysis.tls.hellos:
        print("  none")
    for hello in analysis.tls.hellos:
        print(f"  {hello.src_ip}:{hello.src_port} -> {hello.dst_ip}:{hello.dst_port}  {hello.version}")
        print(f"    ja3 {hello.ja3}")
        print(f"    ja3_string {hello.ja3_string}")
        print(f"    ja4 {hello.ja4}")


def _demo_signal(case: ScenarioCase, analysis: Analysis, alert: bool) -> str:
    flag = "YES" if alert else "no"
    if case.family == "dns":
        dns = analysis.dns
        return (
            f"  {case.filename:<24} max_H {dns.max_label_entropy:7.4f}  "
            f"max_len {dns.max_label_length:>2}  alert {flag}"
        )
    if case.family == "beacon":
        if not analysis.beacon.flows:
            return f"  {case.filename:<24} no multi-packet flow  alert {flag}"
        flow = analysis.beacon.flows[0]
        return (
            f"  {case.filename:<24} cv {flow.cv:7.4f}  "
            f"periodicity {flow.periodicity:7.4f}  alert {flag}"
        )
    if not analysis.tls.hellos:
        return f"  {case.filename:<24} no ClientHello  alert {flag}"
    hello = analysis.tls.hellos[0]
    return f"  {case.filename:<24} ja3 {hello.ja3}  ja4 {hello.ja4}  alert {flag}"


def _render_demo(
    seed: int,
    cases: list[ScenarioCase],
    analyses: dict[str, Analysis],
    report: VerificationReport,
    elapsed: float,
) -> str:
    alerts = {case.file: case.alert for case in report.cases}
    packets = sum(len(case.packets) for case in cases)
    lines = [
        (
            f"greaseproof demo  seed={seed}  fixtures={len(cases)}  "
            f"packets={packets}  {elapsed * 1000:.0f}ms"
        ),
        "",
        "DNS entropy",
    ]
    lines.extend(
        _demo_signal(case, analyses[case.filename], alerts[case.filename])
        for case in cases
        if case.family == "dns"
    )
    lines.append("")
    lines.append("Beacon timing")
    lines.extend(
        _demo_signal(case, analyses[case.filename], alerts[case.filename])
        for case in cases
        if case.family == "beacon"
    )
    lines.append("")
    lines.append("TLS ClientHello")
    lines.extend(
        _demo_signal(case, analyses[case.filename], alerts[case.filename])
        for case in cases
        if case.family == "tls"
    )
    lines.append("")
    lines.append("Confusion matrix")
    lines.append(
        f"  TP {report.tp:>3}   FP {report.fp:>3}   TN {report.tn:>3}   FN {report.fn:>3}   "
        f"Precision {report.precision:.4f}   Recall {report.recall:.4f}   F1 {report.f1:.4f}"
    )
    return "\n".join(lines)


def _cmd_demo(args: argparse.Namespace) -> int:
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="greaseproof-") as temporary:
        corpus = Path(temporary)
        cases = write_corpus(corpus, args.seed)
        report = verify_corpus(corpus)
        analyses = {case.filename: analyze_file(corpus / case.filename) for case in cases}
    elapsed = time.perf_counter() - started
    print(_render_demo(args.seed, cases, analyses, report, elapsed))
    return 0


def _cmd_generate(args: argparse.Namespace) -> int:
    cases = write_corpus(args.out, args.seed)
    packets = sum(len(case.packets) for case in cases)
    print(f"wrote {len(cases)} fixtures ({packets} packets) to {args.out}  seed={args.seed}")
    return 0


def _cmd_analyze(args: argparse.Namespace) -> int:
    analysis = analyze_file(args.pcap)
    if args.format == "json":
        print(json.dumps(analysis_to_dict(analysis), indent=2))
    else:
        _print_analysis(analysis)
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    report = verify_corpus(args.corpus, args.rules)
    chunks: list[str] = []
    if args.format in {"text", "all"}:
        chunks.append(format_text(report))
    if args.format in {"markdown", "all"}:
        chunks.append(format_markdown(report).rstrip("\n"))
    if args.format in {"json", "all"}:
        chunks.append(format_json(report).rstrip("\n"))
    print("\n\n".join(chunks))
    if args.report_dir is not None:
        args.report_dir.mkdir(parents=True, exist_ok=True)
        (args.report_dir / "report.md").write_text(format_markdown(report), encoding="utf-8")
        (args.report_dir / "report.json").write_text(format_json(report), encoding="utf-8")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="greaseproof",
        description=(
            "Deterministic offline PCAP fixtures and detection-engineering checks. "
            "Packet synthesis stays in process."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="generate, analyze, and verify a seeded corpus")
    demo.add_argument("--seed", type=int, default=42)
    demo.set_defaults(func=_cmd_demo)

    generate = sub.add_parser("generate", help="write a seeded PCAP corpus and manifest")
    generate.add_argument("--out", type=Path, required=True)
    generate.add_argument("--seed", type=int, default=42)
    generate.set_defaults(func=_cmd_generate)

    analyze = sub.add_parser("analyze", help="print DNS, beacon, and TLS signals for one PCAP")
    analyze.add_argument("pcap", type=Path)
    analyze.add_argument("--format", choices=("text", "json"), default="text")
    analyze.set_defaults(func=_cmd_analyze)

    verify = sub.add_parser("verify", help="score rules against a corpus and print a confusion matrix")
    verify.add_argument("--corpus", type=Path, required=True)
    verify.add_argument("--rules", type=Path, default=None)
    verify.add_argument("--format", choices=("text", "json", "markdown", "all"), default="all")
    verify.add_argument("--report-dir", type=Path, default=None)
    verify.set_defaults(func=_cmd_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (FileNotFoundError, ValueError, json.JSONDecodeError, OSError) as exc:
        print(f"greaseproof: {exc}", file=sys.stderr)
        return 2
