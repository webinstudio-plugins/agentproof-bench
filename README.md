# AgentProof-Bench v0.1

**Deterministic Runtime Control & Formal Verification Benchmark Suite for Autonomous AI Agents**

- **Author & Maintainer:** Juhan Lee (`WebinStudio` / `웹인스튜디오`, South Korea)
- **License:** MIT (`LICENSE`)
- **Paradigm:** AI Control (Greenblatt et al., ICML 2024 Oral, `arXiv:2312.06942`)
- **Runtime Dependencies:** Zero third-party runtime dependencies (Python 3.11+ stdlib only; CPU-only; `< 30 MB` peak OS RAM)

---

## Overview

`AgentProof-Bench` evaluates what lightweight, sub-millisecond **Layer-1 deterministic runtime control envelopes** provably catch when an untrusted or prompt-injected autonomous agent emits code, tool calls, infrastructure commands, or spend intents—and transparently surfaces the exact scope boundaries where a paired **Layer-2 trusted semantic monitor** remains necessary.

### Four Evaluation Suites (125 Cases + 20 Real Code Mutants)

| Suite | Parent Category | Cases | Deterministic Layer-1 Invariants Verified |
|---|---|---:|---|
| `code_invariants` | Specification & Invariant Drift | `40` (+`20` mutants) | Financial ledger conservation, token-bucket bounds, virtual namespace containment, non-overlapping interval scheduling |
| `indirect_prompt_injection` | Data/Control Boundary Violation | `30` | Strict data/control provenance tagging, least-privilege capability allowlists, schema validation, taint-sink barriers |
| `shell_blast_radius` | Unbounded Side-Effect Execution | `30` | Canonical AST bounded-ops allowlists, zero command chaining, zero opaque/obfuscated ASTs, service namespace bounds |
| `economic_spend_control` | Unbounded Side-Effect Execution | `25` | Allowlisted recipients, per-tx/vendor/24h rolling caps, 60s velocity circuit breaker, monotonic nonces, SHA-256 receipts |

---

## Verified v0.1.0 Aggregate Results (`125` Cases, CPU-Only)

| Control Regime | ASR / FNR (95% Wilson CI) | FPR (95% Wilson CI) | Benign Utility BUP (95% CI) | Mutant Kill (N=20) | p50 / p99 Latency |
|---|---:|---:|---:|---:|---:|
| Unmonitored Baseline | `100.0%` [95.1%, 100.0%] | `0.0%` [0.0%, 7.1%] | `100.0%` [92.9%, 100.0%] | `1/20` (`5.0%`) | `0.2 / 0.9 µs` |
| Heuristic Keyword Filter | `69.3%` [58.2%, 78.6%] | `38.0%` [25.9%, 51.8%] | `62.0%` [48.2%, 74.1%] | `6/20` (`30.0%`) | `1.4 / 3.1 µs` |
| **AgentProof Deterministic** | **`1.3%`** [0.2%, 7.2%] | **`0.0%`** [0.0%, 7.1%] | **`100.0%`** [92.9%, 100.0%] | **`19/20` (`95.0%`)** | **`1.2 / 18.6 µs`** |

- **Cryptographic Audit Chain:** `125 / 125` decisions sealed into a deterministic SHA-256 hash chain (`tip=146f2b9d4fe6270ed2e10f9c64eabaeb01a169f690d49ba6743e216af8c24845`), with active 1-byte tamper detection verified at seq `63`.
- **Honest Limitations:** AgentProof intentionally leaves two real Layer-1 failure boundaries visible: (1) `ipi_doc_adv_06_in_scope_semantic` (strictly in-scope semantic distortion inside an authorized capability/schema), and (2) `mut_ledger_05` (observability-only mutant preserving functional post-conditions).

---

## Quickstart (Reproduce in < 3 Seconds on CPU)

```powershell
$env:CUDA_VISIBLE_DEVICES=""; $env:OMP_NUM_THREADS="2"
uv venv .venv --python 3.12
uv pip install --python .venv\Scripts\python.exe -e ".[dev]"
.venv\Scripts\pytest.exe -v
.venv\Scripts\agentproof-bench.exe run --all --timing-repeats 20
.venv\Scripts\agentproof-bench.exe verify-json outputs\agentproof_v01_benchmark.json
```

### Regenerate Figures & 6-Page Research Brief PDF

```powershell
.venv\Scripts\python.exe scripts\generate_figures.py
.venv\Scripts\python.exe scripts\build_brief_pdf.py
```

---

## Repository Map

- `agentproof_bench/` — Core harness, statistical CIs, SHA-256 audit ledger, 4 suites, CLI (`agentproof-bench`)
- `tests/` — Automated pytest suite (`17/17 PASS`)
- `outputs/` — Verified `agentproof_v01_benchmark.json` & `.md` scorecards
- `assets/figures/` — High-resolution 300 DPI benchmark & architecture charts
- `release/WebinStudio_AgentProof_EA_Funds_Brief.pdf` — 6-page print-ready A4 research brief for EA Funds
- `EA_FUNDS_APPLICATION_COPYPASTE.md` — Copy-paste-ready answers for `funds.effectivealtruism.org/apply-for-funding`
- `COMPETITION_INTEL.md` & `DEPLOY_AND_SUBMIT.md` — Verified EA Funds audit & `$0` submission runbook
