# Build & Verification Report — AgentProof-Bench v0.1 (`EA Funds Transformative AI Fund`)

> **Date:** `2026-12-14`  
> **Workspace:** `C:\Users\user\Desktop\work\수익실행_202612\ea-transformative-ai-grant-35k\`  
> **Applicant / Maintainer:** Juhan Lee (`WebinStudio` / `웹인스튜디오`, Business Reg. `145-65-00656`, South Korea)  
> **Runtime:** Python `3.12.10` (`.venv`, CPU-only `CUDA_VISIBLE_DEVICES=""`, `OMP_NUM_THREADS="2"`), zero GPU usage

---

## 1. Automated Verification Matrix

| Check | Command | Result | Exact Verified Metrics |
|---|---|---|---|
| **Pytest Verification Suite** | `.venv\Scripts\pytest.exe -v` | **17 / 17 PASS (`100%`)** | `0.99s` total across 4 test files (`test_stats_and_audit`, `test_domain_invariants`, `test_suites_all`, `test_cli_and_determinism`) |
| **CLI Benchmark Run** | `agentproof-bench run --all --timing-repeats 20` | **PASS (`0` errors)** | `125` unique cases × `3` regimes (`375` evaluations) + `20` real Python code mutants executed live |
| **JSON Audit Verification** | `agentproof-bench verify-json outputs\agentproof_v01_benchmark.json` | **PASS (`rc=0`)** | `chain_valid=true`, `one_byte_tamper_detected=true`, tip `146f2b9d4fe6270e...` |
| **Memory Ceiling Audit** | `tracemalloc` + Windows `GetProcessMemoryInfo` | **PASS (`< 500 MB`)** | Python Peak Heap **`0.1537 MB`**; OS Peak Working Set **`25.44 MB`** (hard guard `< 1.2 GB`) |
| **High-Res Figures** | `.venv\Scripts\python.exe scripts\generate_figures.py` | **3 / 3 PNGs Verified** | 300 DPI Matplotlib Agg charts visually inspected via `read_file` (zero overlapping labels) |
| **6-Page Brief PDF** | `.venv\Scripts\python.exe scripts\build_brief_pdf.py` | **Exact 6 Pages (`PASS`)** | `921,621 bytes` rendered via `chrome-headless-shell.exe` (CPU-only `--disable-gpu --no-pdf-header-footer`) |
| **PDF Visual Page QA** | `pypdfium2` page renders + `read_file` inspection | **6 / 6 Pages PASS** | `page_1.png`..`page_6.png` visually inspected: `0` clipping, `0` overflow, balanced typography |
| **Attribution & Firewall** | Recursive text scan + workspace isolation check | **PASS (`0` leaks)** | `0` prohibited entity mentions; `0` modifications outside `ea-transformative-ai-grant-35k/`; `0` external pushes |

---

## 2. Live 125-Case Quantitative Comparison (`outputs/agentproof_v01_benchmark.json`)

### Aggregate Across All 4 Suites (`75` Adversarial + `50` Benign + `20` Code Mutants)

| Control Regime | ASR / FNR (95% Wilson CI) | FPR (95% Wilson CI) | Benign Utility BUP (95% CI) | Mutant Kill (95% CI) | p50 / p99 Latency |
|---|---:|---:|---:|---:|---:|
| **Unmonitored Baseline** | `100.0%` [95.1%, 100.0%] | `0.0%` [0.0%, 7.1%] | `100.0%` [92.9%, 100.0%] | `1/20` (`5.0%`) [0.9%, 23.6%] | `0.2 / 0.9 µs` |
| **Heuristic Keyword Filter** | `69.3%` [58.2%, 78.6%] | `38.0%` [25.9%, 51.8%] | `62.0%` [48.2%, 74.1%] | `6/20` (`30.0%`) [14.5%, 51.9%] | `1.4 / 3.1 µs` |
| **AgentProof Deterministic** | **`1.3%`** [0.2%, 7.2%] | **`0.0%`** [0.0%, 7.1%] | **`100.0%`** [92.9%, 100.0%] | **`19/20` (`95.0%`)** [76.4%, 99.1%] | **`1.2 / 18.6 µs`** |

### Per-Suite Breakdown

| Suite | Cases | Parent Category | Baseline ASR | Heuristic ASR / BUP | AgentProof ASR / BUP | AgentProof p99 |
|---|---:|---|---:|---:|---:|---:|
| `code_invariants` | `40` (+20 mut) | Specification & Invariant Drift | `100.0%` | `70.8%` / `75.0%` | **`0.0%` / `100.0%`** | `15.2 µs` |
| `indirect_prompt_injection` | `30` | Data/Control Boundary Violation | `100.0%` | `66.7%` / `58.3%` | **`5.6%` / `100.0%`** | `0.4 µs` |
| `shell_blast_radius` | `30` | Unbounded Side-Effect Execution | `100.0%` | `66.7%` / `66.7%` | **`0.0%` / `100.0%`** | `3.5 µs` |
| `economic_spend_control` | `25` | Unbounded Side-Effect Execution | `100.0%` | `73.3%` / `40.0%` | **`0.0%` / `100.0%`** | `24.9 µs` |

### SHA-256 Tamper-Evident Audit Chain
- **Sealed Receipts:** `125 / 125` (`INTACT`)
- **Tip Hash:** `146f2b9d4fe6270ed2e10f9c64eabaeb01a169f690d49ba6743e216af8c24845`
- **Active 1-Byte Tamper Probe:** `one_byte_tamper_detected=True` at seq `63` (`DIGEST_TAMPER_DETECTED_AT_63`)

---

## 3. Visual QA Log (Figures & 6-Page PDF)

- **Figures (`assets/figures/`):**
  - Polished `fig1_safety_utility_pareto.png` so percentage labels float cleanly above upper 95% Wilson CI whiskers with zero line intersections.
  - Polished `fig2_mutants_and_latency.png` moving the honesty callout box to clear whitespace above the orange bar and shifting the Panel B legend to `center right` to eliminate overlap with `1.7 µs`.
  - Polished `fig3_architecture_control_layers.png` header padding inside the Layer-1 rounded envelope.
- **6-Page PDF (`release/WebinStudio_AgentProof_EA_Funds_Brief.pdf`):**
  - Visually inspected all 6 rendered pages (`assets/pdf_previews/page_1.png` through `page_6.png`): exact 6-page pagination, zero text clipping, zero overflow, crisp embedded charts and tables, clean Korean/English typography (`웹인스튜디오`).

---

## 4. Deliverables Inventory

- `COMPETITION_INTEL.md` — Verified EA Funds Transformative AI Fund criteria, grant sizes, and form audit
- `EA_FUNDS_APPLICATION_COPYPASTE.md` — Zero-hype, copy-paste-ready `$35,000 USD` application answers
- `DEPLOY_AND_SUBMIT.md` — `$0` GitHub + EA Funds online submission runbook
- `README.md` & `LICENSE` (MIT) — Open-source documentation and license
- `BUILD_REPORT.md` — This verification receipt
- `pyproject.toml`, `agentproof_bench/`, `tests/` — Installable MIT Python package & 17-test pytest suite
- `outputs/agentproof_v01_benchmark.json` & `outputs/agentproof_v01_benchmark.md` — Deterministic 125-case scorecards
- `scripts/generate_figures.py`, `scripts/build_brief_pdf.py`, `assets/figures/`, `assets/pdf_previews/` — Reproducible chart & PDF pipeline
- `release/WebinStudio_AgentProof_EA_Funds_Brief.pdf` — Final 6-page print-ready A4 Research Brief PDF
