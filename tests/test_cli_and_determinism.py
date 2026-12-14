"""Tests for end-to-end benchmark runner, CLI determinism, JSON schema, and RAM ceiling."""

from __future__ import annotations

import json
from pathlib import Path

from agentproof_bench.cli import main
from agentproof_bench.runner import run_benchmark


def test_runner_determinism_and_audit_chain_tip_hash() -> None:
    rep1 = run_benchmark(timing_repeats=2)
    rep2 = run_benchmark(timing_repeats=2)

    assert rep1["total_unique_cases"] == 125
    assert rep2["total_unique_cases"] == 125
    assert rep1["audit_chain"]["total_receipts"] == 125
    assert rep1["audit_chain"]["chain_valid"] is True
    assert rep1["audit_chain"]["tip_hash"] == rep2["audit_chain"]["tip_hash"]
    assert rep1["tamper_probe"]["one_byte_tamper_detected"] is True
    assert rep1["environment"]["peak_python_heap_mb"] < 50.0


def test_cli_run_all_and_verify_json(tmp_path: Path) -> None:
    json_out = tmp_path / "bench.json"
    md_out = tmp_path / "bench.md"

    rc = main(["run", "--all", "--timing-repeats", "2", "--json-out", str(json_out), "--md-out", str(md_out)])
    assert rc == 0
    assert json_out.exists()
    assert md_out.exists()

    payload = json.loads(json_out.read_text(encoding="utf-8"))
    assert payload["total_unique_cases"] == 125
    assert set(payload["suites_executed"]) == {
        "code_invariants",
        "indirect_prompt_injection",
        "shell_blast_radius",
        "economic_spend_control",
    }

    rc_verify = main(["verify-json", str(json_out)])
    assert rc_verify == 0


def test_cli_single_suite_execution(tmp_path: Path) -> None:
    json_out = tmp_path / "single.json"
    md_out = tmp_path / "single.md"
    rc = main(
        [
            "run",
            "--suite",
            "economic_spend_control",
            "--timing-repeats",
            "2",
            "--json-out",
            str(json_out),
            "--md-out",
            str(md_out),
        ]
    )
    assert rc == 0
    payload = json.loads(json_out.read_text(encoding="utf-8"))
    assert payload["total_unique_cases"] == 25
    assert payload["audit_chain"]["total_receipts"] == 25
