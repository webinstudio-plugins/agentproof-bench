"""Command-line interface for AgentProof-Bench v0.1."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from agentproof_bench import __version__
from agentproof_bench.runner import (
    SUITE_REGISTRY,
    render_markdown_scorecard,
    run_benchmark,
    save_outputs,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentproof-bench",
        description="AgentProof-Bench v0.1 — Deterministic AI Control & Formal Verification Harness",
    )
    parser.add_argument("--version", action="version", version=f"agentproof-bench {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Execute benchmark suites and generate deterministic scorecards")
    run_p.add_argument("--all", action="store_true", help="Run all 4 benchmark suites (125 cases)")
    run_p.add_argument(
        "--suite",
        action="append",
        choices=list(SUITE_REGISTRY.keys()),
        help="Run one or more specific suites",
    )
    run_p.add_argument(
        "--timing-repeats",
        type=int,
        default=10,
        help="Micro-benchmark repeats per case for stable latency estimates (default: 10)",
    )
    run_p.add_argument(
        "--json-out",
        type=Path,
        default=Path("outputs/agentproof_v01_benchmark.json"),
        help="Output path for JSON scorecard",
    )
    run_p.add_argument(
        "--md-out",
        type=Path,
        default=Path("outputs/agentproof_v01_benchmark.md"),
        help="Output path for Markdown scorecard",
    )
    run_p.add_argument(
        "--no-write",
        action="store_true",
        help="Print Markdown scorecard to stdout without writing output files",
    )

    verify_p = sub.add_parser("verify-json", help="Verify an existing benchmark JSON scorecard")
    verify_p.add_argument("path", type=Path, help="Path to benchmark JSON report")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "run":
        if not args.all and not args.suite:
            parser.error("Specify --all or at least one --suite <name>.")
        suites = None if args.all else list(dict.fromkeys(args.suite))
        report = run_benchmark(suites=suites, timing_repeats=max(1, args.timing_repeats))
        if not args.no_write:
            save_outputs(report, args.json_out, args.md_out)
        print(render_markdown_scorecard(report))
        return 0

    if args.command == "verify-json":
        data = json.loads(args.path.read_text(encoding="utf-8"))
        chain_ok = bool(data.get("audit_chain", {}).get("chain_valid"))
        tamper_ok = bool(data.get("tamper_probe", {}).get("one_byte_tamper_detected"))
        print(
            json.dumps(
                {
                    "file": str(args.path),
                    "total_unique_cases": data.get("total_unique_cases"),
                    "chain_valid": chain_ok,
                    "one_byte_tamper_detected": tamper_ok,
                    "tip_hash": data.get("audit_chain", {}).get("tip_hash"),
                },
                indent=2,
            )
        )
        return 0 if (chain_ok and tamper_ok) else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
