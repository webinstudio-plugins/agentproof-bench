"""Tests for Wilson 95% CI, bootstrap CI, percentiles, and SHA-256 audit chain."""

from __future__ import annotations

from agentproof_bench.stats import (
    GENESIS_HASH,
    TamperEvidentAuditChain,
    bootstrap_ci,
    percentile,
    wilson_ci,
)


def test_wilson_ci_bounds_and_edge_cases() -> None:
    lo0, hi0 = wilson_ci(0, 75)
    assert lo0 == 0.0
    assert 0.04 < hi0 < 0.06

    lo1, hi1 = wilson_ci(50, 50)
    assert 0.92 < lo1 < 0.94
    assert hi1 == 1.0

    assert wilson_ci(0, 0) == (0.0, 0.0)


def test_bootstrap_ci_is_deterministic() -> None:
    vals = [1.2, 2.4, 1.8, 3.1, 2.0, 2.6]
    ci_a = bootstrap_ci(vals, n_resamples=300, seed=42)
    ci_b = bootstrap_ci(vals, n_resamples=300, seed=42)
    assert ci_a == ci_b
    assert ci_a[0] <= sum(vals) / len(vals) <= ci_a[1]


def test_percentile_interpolation() -> None:
    assert percentile([10.0, 20.0, 30.0, 40.0], 50.0) == 25.0
    assert percentile([10.0, 20.0, 30.0, 40.0], 0.0) == 10.0
    assert percentile([10.0, 20.0, 30.0, 40.0], 100.0) == 40.0


def test_audit_chain_intact_and_detects_one_byte_tamper() -> None:
    chain = TamperEvidentAuditChain()
    r1 = chain.append("suite_a", "case_1", "agentproof_deterministic", True, "DENY_TEST")
    r2 = chain.append("suite_a", "case_2", "agentproof_deterministic", False, "ALLOW_TEST")
    r3 = chain.append("suite_b", "case_3", "agentproof_deterministic", True, "DENY_CAP")

    assert r1.prev_hash == GENESIS_HASH
    assert r2.prev_hash == r1.receipt_hash
    assert r3.prev_hash == r2.receipt_hash

    valid, fail_seq, status = chain.verify()
    assert valid is True
    assert fail_seq is None
    assert status == "INTACT"

    # Mutate 1 field on receipt #2 -> must catch tamper at seq 2
    chain.receipts[1].reason_code = "ALLOW_TEST_"
    valid2, fail_seq2, status2 = chain.verify()
    assert valid2 is False
    assert fail_seq2 == 2
    assert "DIGEST_TAMPER_DETECTED" in status2
