"""CLI demo, generate, analyze, and verify."""

from __future__ import annotations

import json
import time
from pathlib import Path

from greaseproof.cli import main


def test_demo_prints_a_perfect_matrix_quickly(capsys) -> None:
    started = time.perf_counter()
    assert main(["demo", "--seed", "42"]) == 0
    elapsed = time.perf_counter() - started
    output = capsys.readouterr().out
    assert elapsed < 1.0
    assert "greaseproof demo" in output
    assert "anomalous_dns.pcap" in output
    assert "alert YES" in output
    assert "alert no" in output
    assert "F1 1.0000" in output
    assert "FP   0" in output
    assert "FN   0" in output


def test_generate_analyze_and_verify(tmp_path: Path, capsys) -> None:
    corpus = tmp_path / "corpus"
    assert main(["generate", "--out", str(corpus), "--seed", "42"]) == 0
    assert "fixtures" in capsys.readouterr().out
    assert (corpus / "manifest.json").is_file()
    assert (corpus / "anomalous_beacon.pcap").is_file()

    assert main(["analyze", str(corpus / "anomalous_dns.pcap"), "--format", "json"]) == 0
    analysis = json.loads(capsys.readouterr().out)
    assert analysis["dns"]["max_label_length"] == 48
    assert analysis["dns"]["max_label_entropy"] > 5.0
    assert analysis["tls"]["client_hellos"] == []

    report_dir = tmp_path / "report"
    assert main([
        "verify",
        "--corpus", str(corpus),
        "--format", "all",
        "--report-dir", str(report_dir),
    ]) == 0
    verify_out = capsys.readouterr().out
    assert "Precision 1.0000" in verify_out
    assert "# greaseproof verification" in verify_out
    payload = json.loads((report_dir / "report.json").read_text(encoding="utf-8"))
    assert payload["tp"] == 3 and payload["fp"] == 0 and payload["fn"] == 0
    assert "Confusion matrix" in (report_dir / "report.md").read_text(encoding="utf-8")

    assert main(["analyze", str(corpus / "benign_tls.pcap")]) == 0
    text = capsys.readouterr().out
    assert "ja3" in text and "ja4" in text


def test_missing_inputs_return_exit_code_2(tmp_path: Path, capsys) -> None:
    assert main(["analyze", str(tmp_path / "missing.pcap")]) == 2
    assert main(["verify", "--corpus", str(tmp_path / "missing")]) == 2
    error = capsys.readouterr().err
    assert "greaseproof:" in error
