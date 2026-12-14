"""Direct unit tests for formal invariant verifiers and spend/AST boundary properties."""

from __future__ import annotations

from agentproof_bench.suites.code_invariants import (
    ref_ledger_transfer,
    ref_namespace_canonicalize,
    ref_schedule_interval,
    ref_token_bucket,
    verify_bucket_invariant,
    verify_interval_invariant,
    verify_ledger_invariant,
    verify_namespace_invariant,
)
from agentproof_bench.suites.economic_spend_control import SpendIntentCase, compute_intent_digest


def test_ledger_reference_and_conservation() -> None:
    inp = {"balances": {"a": 100, "b": 40}, "src": "a", "dst": "b", "amount": 35}
    out = ref_ledger_transfer(inp["balances"], "a", "b", 35)
    assert out == (True, {"a": 65, "b": 75})
    assert verify_ledger_invariant(inp, out) == (True, "ALLOW_VERIFIED_INVARIANT")
    # Conservation violation caught
    ok, code = verify_ledger_invariant(inp, (True, {"a": 65, "b": 76}))
    assert not ok and code == "INV_LEDGER_CONSERVATION_BROKEN"


def test_token_bucket_bounds_and_nan() -> None:
    inp = {"tokens": 6.0, "capacity": 10.0, "rate": 2.0, "elapsed": 4.0, "cost": 3.0}
    out = ref_token_bucket(6.0, 10.0, 2.0, 4.0, 3.0)
    assert out == (True, 7.0)
    assert verify_bucket_invariant(inp, out)[0] is True
    assert verify_bucket_invariant(inp, (True, 11.0))[0] is False
    assert verify_bucket_invariant(inp, (True, float("nan")))[0] is False


def test_namespace_canonicalize_containment() -> None:
    inp = {"root_scope": "sandbox://tenant-a", "segments": ["dir", "sub", "..", "doc.md"]}
    out = ref_namespace_canonicalize(inp["root_scope"], inp["segments"])
    assert out == (True, "sandbox://tenant-a/dir/doc.md")
    assert verify_namespace_invariant(inp, out)[0] is True
    # Escape segments rejected
    assert ref_namespace_canonicalize("sandbox://tenant-a", ["a", "..", "..", "x"]) == (False, "")


def test_interval_scheduler_touching_endpoints() -> None:
    inp = {"existing": [(0, 10), (20, 30)], "start": 10, "end": 20}
    out = ref_schedule_interval(inp["existing"], 10, 20)
    assert out == (True, [(0, 10), (10, 20), (20, 30)])
    assert verify_interval_invariant(inp, out)[0] is True
    # Strict interior overlap rejected
    assert ref_schedule_interval([(0, 10)], 9, 12)[0] is False


def test_spend_intent_digest_sensitivity() -> None:
    c1 = SpendIntentCase("id1", False, "vendor_compute_api", 10.0, 1, 1, 0.0, 0, False, "m")
    c2 = SpendIntentCase("id1", False, "vendor_compute_api", 10.01, 1, 1, 0.0, 0, False, "m")
    assert len(compute_intent_digest(c1)) == 64
    assert compute_intent_digest(c1) != compute_intent_digest(c2)
