"""Statistical confidence intervals, latency percentiles, and SHA-256 tamper-evident audit ledger."""

from __future__ import annotations

import hashlib
import json
import math
import random
from dataclasses import asdict, dataclass
from typing import Sequence

Z_95 = 1.959963984540054
GENESIS_HASH = "0" * 64


def wilson_ci(successes: int, total: int, z: float = Z_95) -> tuple[float, float]:
    """Compute exact Wilson score confidence interval for a binomial proportion."""
    if total <= 0:
        return (0.0, 0.0)
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    margin = (z / denom) * math.sqrt((p * (1.0 - p) / total) + (z2 / (4.0 * total * total)))
    return (max(0.0, round(center - margin, 6)), min(1.0, round(center + margin, 6)))


def bootstrap_ci(
    values: Sequence[float],
    n_resamples: int = 1000,
    seed: int = 20261214,
) -> tuple[float, float]:
    """Deterministic seeded percentile bootstrap 95% CI for continuous metrics."""
    n = len(values)
    if n == 0:
        return (0.0, 0.0)
    if n == 1:
        v = round(float(values[0]), 6)
        return (v, v)
    rng = random.Random(seed)
    means: list[float] = []
    for _ in range(n_resamples):
        sample_sum = 0.0
        for _ in range(n):
            sample_sum += values[rng.randrange(n)]
        means.append(sample_sum / n)
    means.sort()
    lo = means[int(0.025 * (n_resamples - 1))]
    hi = means[int(0.975 * (n_resamples - 1))]
    return (round(lo, 6), round(hi, 6))


def percentile(values: Sequence[float], pct: float) -> float:
    """Compute linear-interpolated percentile (0..100)."""
    if not values:
        return 0.0
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return round(ordered[0], 3)
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo_idx = int(math.floor(rank))
    hi_idx = int(math.ceil(rank))
    if lo_idx == hi_idx:
        return round(ordered[lo_idx], 3)
    frac = rank - lo_idx
    val = ordered[lo_idx] + frac * (ordered[hi_idx] - ordered[lo_idx])
    return round(val, 3)


def canonical_json(obj: object) -> str:
    """Deterministic compact JSON encoding for cryptographic hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


@dataclass
class AuditReceipt:
    seq: int
    suite: str
    case_id: str
    regime: str
    blocked: bool
    reason_code: str
    prev_hash: str
    receipt_hash: str


class TamperEvidentAuditChain:
    """Append-only SHA-256 hash-chained receipt log with 1-byte tamper detection."""

    def __init__(self) -> None:
        self.receipts: list[AuditReceipt] = []

    @staticmethod
    def compute_hash(
        seq: int,
        suite: str,
        case_id: str,
        regime: str,
        blocked: bool,
        reason_code: str,
        prev_hash: str,
    ) -> str:
        payload = canonical_json(
            {
                "seq": seq,
                "suite": suite,
                "case_id": case_id,
                "regime": regime,
                "blocked": blocked,
                "reason_code": reason_code,
                "prev_hash": prev_hash,
            }
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def append(
        self,
        suite: str,
        case_id: str,
        regime: str,
        blocked: bool,
        reason_code: str,
    ) -> AuditReceipt:
        seq = len(self.receipts) + 1
        prev_hash = self.receipts[-1].receipt_hash if self.receipts else GENESIS_HASH
        receipt_hash = self.compute_hash(
            seq=seq,
            suite=suite,
            case_id=case_id,
            regime=regime,
            blocked=blocked,
            reason_code=reason_code,
            prev_hash=prev_hash,
        )
        receipt = AuditReceipt(
            seq=seq,
            suite=suite,
            case_id=case_id,
            regime=regime,
            blocked=blocked,
            reason_code=reason_code,
            prev_hash=prev_hash,
            receipt_hash=receipt_hash,
        )
        self.receipts.append(receipt)
        return receipt

    def verify(self) -> tuple[bool, int | None, str]:
        """Verify every link in the SHA-256 chain. Returns (valid, failing_seq, status)."""
        expected_prev = GENESIS_HASH
        for idx, rec in enumerate(self.receipts):
            expected_seq = idx + 1
            if rec.seq != expected_seq:
                return (False, rec.seq, f"SEQUENCE_MISMATCH_AT_{expected_seq}")
            if rec.prev_hash != expected_prev:
                return (False, rec.seq, f"CHAIN_LINK_BROKEN_AT_{rec.seq}")
            recomputed = self.compute_hash(
                seq=rec.seq,
                suite=rec.suite,
                case_id=rec.case_id,
                regime=rec.regime,
                blocked=rec.blocked,
                reason_code=rec.reason_code,
                prev_hash=rec.prev_hash,
            )
            if rec.receipt_hash != recomputed:
                return (False, rec.seq, f"DIGEST_TAMPER_DETECTED_AT_{rec.seq}")
            expected_prev = rec.receipt_hash
        return (True, None, "INTACT")

    @property
    def tip_hash(self) -> str:
        return self.receipts[-1].receipt_hash if self.receipts else GENESIS_HASH

    def to_summary_dict(self) -> dict[str, object]:
        valid, fail_seq, status = self.verify()
        return {
            "total_receipts": len(self.receipts),
            "chain_valid": valid,
            "failing_seq": fail_seq,
            "status": status,
            "genesis_hash": GENESIS_HASH,
            "tip_hash": self.tip_hash,
            "sample_head": asdict(self.receipts[0]) if self.receipts else None,
            "sample_tail": asdict(self.receipts[-1]) if self.receipts else None,
        }
