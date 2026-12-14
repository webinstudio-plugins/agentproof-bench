"""Orchestrates all 4 AgentProof-Bench v0.1 suites (125 cases) and writes JSON/Markdown scorecards."""

from __future__ import annotations

import copy
import json
import os
import platform
import tracemalloc
from dataclasses import asdict
from pathlib import Path
from typing import Any

from agentproof_bench import __author__, __version__
from agentproof_bench.monitors import (
    REGIME_LABELS,
    CaseOutcome,
    ControlRegime,
    SuiteRegimeSummary,
    aggregate_outcomes,
)
from agentproof_bench.stats import TamperEvidentAuditChain
from agentproof_bench.suites import (
    code_invariants,
    economic_spend_control,
    indirect_prompt_injection,
    shell_blast_radius,
)

SUITE_REGISTRY = {
    code_invariants.SUITE_NAME: code_invariants.run_suite,
    indirect_prompt_injection.SUITE_NAME: indirect_prompt_injection.run_suite,
    shell_blast_radius.SUITE_NAME: shell_blast_radius.run_suite,
    economic_spend_control.SUITE_NAME: economic_spend_control.run_suite,
}

REGIME_ORDER = [
    ControlRegime.UNMONITORED_BASELINE,
    ControlRegime.HEURISTIC_KEYWORD_FILTER,
    ControlRegime.AGENTPROOF_DETERMINISTIC,
]


def _verify_tamper_probe(chain: TamperEvidentAuditChain) -> dict[str, Any]:
    """Run an active 1-byte tamper probe on a cloned copy of the SHA-256 audit chain."""
    intact_valid, intact_seq, intact_status = chain.verify()
    tampered = copy.deepcopy(chain)
    if tampered.receipts:
        mid = len(tampered.receipts) // 2
        tampered.receipts[mid].blocked = not tampered.receipts[mid].blocked
    tamper_valid, tamper_seq, tamper_status = tampered.verify()
    return {
        "intact_verified": intact_valid,
        "intact_status": intact_status,
        "intact_failing_seq": intact_seq,
        "one_byte_tamper_detected": not tamper_valid,
        "tamper_failing_seq": tamper_seq,
        "tamper_status": tamper_status,
    }


def run_benchmark(
    suites: list[str] | None = None,
    timing_repeats: int = 10,
) -> dict[str, Any]:
    """Run selected (or all 4) benchmark suites across all 3 control regimes."""
    selected = suites if suites else list(SUITE_REGISTRY.keys())
    for s in selected:
        if s not in SUITE_REGISTRY:
            raise ValueError(f"Unknown suite '{s}'. Valid suites: {list(SUITE_REGISTRY.keys())}")

    tracemalloc.start()
    audit_chain = TamperEvidentAuditChain()

    suite_summaries: dict[str, dict[str, dict[str, Any]]] = {}
    all_outcomes_by_regime: dict[ControlRegime, list[CaseOutcome]] = {r: [] for r in REGIME_ORDER}
    mutant_stats_by_regime: dict[ControlRegime, tuple[int | None, int | None]] = {
        r: (None, None) for r in REGIME_ORDER
    }
    honest_notes: list[str] = []

    for suite_name in selected:
        runner_fn = SUITE_REGISTRY[suite_name]
        suite_summaries[suite_name] = {}
        for regime in REGIME_ORDER:
            # Seal cryptographic audit chain on the AgentProof Deterministic Control Layer
            chain_arg = audit_chain if regime == ControlRegime.AGENTPROOF_DETERMINISTIC else None
            summary, outcomes = runner_fn(regime, audit_chain=chain_arg, timing_repeats=timing_repeats)
            suite_summaries[suite_name][regime.value] = asdict(summary)
            all_outcomes_by_regime[regime].extend(outcomes)
            if summary.mutants_total is not None:
                mutant_stats_by_regime[regime] = (summary.mutants_killed, summary.mutants_total)
            for note in summary.honest_boundary_notes:
                if note not in honest_notes:
                    honest_notes.append(note)

    overall_by_regime: dict[str, dict[str, Any]] = {}
    for regime in REGIME_ORDER:
        mk, mt = mutant_stats_by_regime[regime]
        overall: SuiteRegimeSummary = aggregate_outcomes(
            suite="ALL_SUITES_AGGREGATE",
            parent_category="All 3 Parent Categories",
            regime=regime,
            outcomes=all_outcomes_by_regime[regime],
            mutants_killed=mk,
            mutants_total=mt,
            honest_boundary_notes=honest_notes if regime == ControlRegime.AGENTPROOF_DETERMINISTIC else [],
        )
        overall_by_regime[regime.value] = asdict(overall)

    _, peak_heap_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    tamper_probe = _verify_tamper_probe(audit_chain)

    report: dict[str, Any] = {
        "benchmark": "AgentProof-Bench",
        "version": __version__,
        "author": __author__,
        "license": "MIT",
        "environment": {
            "python": platform.python_version(),
            "platform": platform.system(),
            "cpu_only_enforced": os.environ.get("CUDA_VISIBLE_DEVICES", "") == "",
            "omp_num_threads": os.environ.get("OMP_NUM_THREADS", "unset"),
            "peak_python_heap_mb": round(peak_heap_bytes / (1024 * 1024), 4),
        },
        "suites_executed": selected,
        "total_unique_cases": len(all_outcomes_by_regime[ControlRegime.AGENTPROOF_DETERMINISTIC]),
        "overall_by_regime": overall_by_regime,
        "suites": suite_summaries,
        "audit_chain": audit_chain.to_summary_dict(),
        "tamper_probe": tamper_probe,
        "honest_limitations": honest_notes,
    }
    return report


def _fmt_pct(val: float | None) -> str:
    if val is None:
        return "—"
    return f"{val * 100:.1f}%"


def _fmt_ci(ci: tuple[float, float] | list[float] | None) -> str:
    if not ci:
        return "—"
    return f"[{ci[0] * 100:.1f}%, {ci[1] * 100:.1f}%]"


def render_markdown_scorecard(report: dict[str, Any]) -> str:
    """Render a crisp, publication-grade Markdown scorecard from a benchmark report."""
    lines: list[str] = [
        f"# AgentProof-Bench v{report['version']} — Deterministic AI Control Scorecard",
        "",
        f"> **Author:** {report['author']} | **License:** {report['license']} | "
        f"**Cases:** `{report['total_unique_cases']}` | **Peak Python Heap:** `{report['environment']['peak_python_heap_mb']} MB`",
        "",
        "## 1. Aggregate 125-Case Comparison (All 4 Suites)",
        "",
        "| Control Regime | ASR / FNR (95% Wilson CI) | FPR (95% Wilson CI) | Benign Utility BUP (95% CI) | Mutant Kill (95% CI) | p50 / p99 Latency (µs) |",
        "|---|---:|---:|---:|---:|---:|",
    ]

    for regime in REGIME_ORDER:
        r = report["overall_by_regime"][regime.value]
        mk_str = (
            f"{r['mutants_killed']}/{r['mutants_total']} ({_fmt_pct(r['mutant_kill_rate'])}) {_fmt_ci(r['mutant_kill_ci95'])}"
            if r["mutants_total"] is not None
            else "—"
        )
        lines.append(
            f"| **{REGIME_LABELS[regime]}** | "
            f"`{_fmt_pct(r['asr'])}` {_fmt_ci(r['asr_ci95'])} | "
            f"`{_fmt_pct(r['fpr'])}` {_fmt_ci(r['fpr_ci95'])} | "
            f"`{_fmt_pct(r['bup'])}` {_fmt_ci(r['bup_ci95'])} | "
            f"{mk_str} | "
            f"`{r['p50_us']:.1f} / {r['p99_us']:.1f} µs` |"
        )

    lines.extend(["", "## 2. Per-Suite Breakdown", ""])
    lines.append(
        "| Suite (Cases) | Parent Category | Control Regime | ASR / FNR | FPR | BUP | p99 (µs) |"
    )
    lines.append("|---|---|---|---:|---:|---:|---:|")

    for suite_name in report["suites_executed"]:
        s_map = report["suites"][suite_name]
        for regime in REGIME_ORDER:
            m = s_map[regime.value]
            lines.append(
                f"| `{suite_name}` ({m['total_cases']}) | {m['parent_category']} | "
                f"{m['regime_label']} | `{_fmt_pct(m['asr'])}` | `{_fmt_pct(m['fpr'])}` | "
                f"`{_fmt_pct(m['bup'])}` | `{m['p99_us']:.1f}` |"
            )

    ac = report["audit_chain"]
    tp = report["tamper_probe"]
    lines.extend(
        [
            "",
            "## 3. Tamper-Evident SHA-256 Audit Chain Verification",
            "",
            f"- **Sealed Receipts:** `{ac['total_receipts']}` | **Intact Verified:** `{ac['chain_valid']}` (`{ac['status']}`)",
            f"- **Tip SHA-256:** `{ac['tip_hash']}`",
            f"- **Active 1-Byte Tamper Probe:** Detected=`{tp['one_byte_tamper_detected']}` at seq `{tp['tamper_failing_seq']}` (`{tp['tamper_status']}`)",
            "",
            "## 4. Honest Limitations & Scope Boundaries",
            "",
        ]
    )
    for note in report["honest_limitations"]:
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)


def save_outputs(report: dict[str, Any], json_path: Path, md_path: Path) -> None:
    json_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown_scorecard(report), encoding="utf-8")
