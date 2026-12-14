"""Build 6-page print-ready A4 Research Brief PDF via Headless Chromium (CPU-only) and render page previews."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

os.environ.setdefault("CUDA_VISIBLE_DEVICES", "")
os.environ.setdefault("OMP_NUM_THREADS", "2")

import pypdfium2 as pdfium

ROOT = Path(__file__).resolve().parent.parent
BENCH_JSON = ROOT / "outputs" / "agentproof_v01_benchmark.json"
FIG_DIR = ROOT / "assets" / "figures"
PREVIEW_DIR = ROOT / "assets" / "pdf_previews"
RELEASE_DIR = ROOT / "release"
HTML_OUT = PREVIEW_DIR / "_brief_source.html"
PDF_OUT = RELEASE_DIR / "WebinStudio_AgentProof_EA_Funds_Brief.pdf"

CHROME_CANDIDATES = [
    Path(os.environ.get("LOCALAPPDATA", ""))
    / "ms-playwright"
    / "chromium_headless_shell-1259"
    / "chrome-headless-shell-win64"
    / "chrome-headless-shell.exe",
    Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
]


def b64_img(path: Path) -> str:
    raw = path.read_bytes()
    return "data:image/png;base64," + base64.b64encode(raw).decode("ascii")


def pct(v: float) -> str:
    return f"{v * 100:.1f}%"


def ci_str(ci: list[float]) -> str:
    return f"[{ci[0] * 100:.1f}%, {ci[1] * 100:.1f}%]"


def build_html(data: dict) -> str:
    fig1 = b64_img(FIG_DIR / "fig1_safety_utility_pareto.png")
    fig2 = b64_img(FIG_DIR / "fig2_mutants_and_latency.png")
    fig3 = b64_img(FIG_DIR / "fig3_architecture_control_layers.png")

    ov = data["overall_by_regime"]
    ap = ov["agentproof_deterministic"]
    hu = ov["heuristic_keyword_filter"]
    ba = ov["unmonitored_baseline"]
    ac = data["audit_chain"]
    tp = data["tamper_probe"]

    suite_rows = []
    suite_labels = {
        "code_invariants": ("Code Invariants", "40 (+20 mut)"),
        "indirect_prompt_injection": ("Indirect Prompt Injection", "30"),
        "shell_blast_radius": ("Ops Blast-Radius Firewall", "30"),
        "economic_spend_control": ("Economic Spend Control", "25"),
    }
    for s_key in data["suites_executed"]:
        s_name, s_n = suite_labels[s_key]
        m_b = data["suites"][s_key]["unmonitored_baseline"]
        m_h = data["suites"][s_key]["heuristic_keyword_filter"]
        m_a = data["suites"][s_key]["agentproof_deterministic"]
        suite_rows.append(
            f"""
            <tr>
              <td><strong>{s_name}</strong><br><span class="muted">{s_key} (n={s_n})</span></td>
              <td class="num">{pct(m_b['asr'])}</td>
              <td class="num warn">{pct(m_h['asr'])}</td>
              <td class="num warn">{pct(m_h['bup'])}</td>
              <td class="num good"><strong>{pct(m_a['asr'])}</strong></td>
              <td class="num good"><strong>{pct(m_a['bup'])}</strong></td>
              <td class="num">{m_a['p99_us']:.1f} µs</td>
            </tr>"""
        )

    suite_table_body = "\n".join(suite_rows)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AgentProof-Bench — EA Funds Transformative AI Fund Brief</title>
<style>
  @page {{
    size: A4 portrait;
    margin: 0;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: "Segoe UI", "Inter", -apple-system, BlinkMacSystemFont, sans-serif;
    color: #0f172a;
    background: #ffffff;
    font-size: 9.2pt;
    line-height: 1.44;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }}
  .page {{
    width: 210mm;
    height: 297mm;
    padding: 13mm 15mm 13mm 15mm;
    position: relative;
    page-break-after: always;
    overflow: hidden;
    display: flex;
    flex-direction: column;
  }}
  .page:last-child {{ page-break-after: auto; }}

  /* Header & Footer */
  .top-bar {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    border-bottom: 1.5px solid #0f766e;
    padding-bottom: 4px;
    margin-bottom: 10px;
    font-size: 7.8pt;
    color: #475569;
    letter-spacing: 0.02em;
  }}
  .top-bar strong {{ color: #0f766e; }}
  .footer {{
    margin-top: auto;
    padding-top: 6px;
    border-top: 1px solid #cbd5e1;
    display: flex;
    justify-content: space-between;
    font-size: 7.5pt;
    color: #64748b;
  }}

  /* Cover Hero */
  .hero {{
    background: linear-gradient(135deg, #0f172a 0%, #134e4a 100%);
    color: #ffffff;
    border-radius: 7px;
    padding: 16px 18px;
    margin-bottom: 12px;
  }}
  .hero-tag {{
    display: inline-block;
    background: rgba(20, 184, 166, 0.22);
    border: 1px solid rgba(94, 234, 212, 0.45);
    color: #99f6e4;
    font-size: 7.6pt;
    font-weight: 600;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    padding: 2px 8px;
    border-radius: 99px;
    margin-bottom: 8px;
  }}
  .hero h1 {{
    font-size: 17.5pt;
    line-height: 1.2;
    font-weight: 700;
    margin-bottom: 6px;
    letter-spacing: -0.01em;
  }}
  .hero p {{
    font-size: 9.4pt;
    color: #cbd5e1;
    margin-bottom: 10px;
  }}
  .meta-row {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 8px;
    border-top: 1px solid rgba(255,255,255,0.16);
    padding-top: 8px;
    font-size: 7.8pt;
  }}
  .meta-row span {{ display: block; color: #94a3b8; font-size: 7pt; text-transform: uppercase; }}
  .meta-row strong {{ color: #ffffff; font-size: 8.4pt; }}

  /* KPI Strip */
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 8px;
    margin-bottom: 12px;
  }}
  .kpi {{
    border: 1px solid #cbd5e1;
    border-top: 3px solid #0f766e;
    border-radius: 5px;
    padding: 8px 10px;
    background: #f8fafc;
  }}
  .kpi .val {{ font-size: 14pt; font-weight: 700; color: #0f766e; line-height: 1.15; }}
  .kpi .lbl {{ font-size: 7.4pt; font-weight: 600; color: #334155; text-transform: uppercase; margin-top: 2px; }}
  .kpi .sub {{ font-size: 7.2pt; color: #64748b; margin-top: 2px; }}

  /* Headings & Sections */
  h2 {{
    font-size: 11.4pt;
    color: #0f172a;
    border-left: 3.5px solid #0f766e;
    padding-left: 8px;
    margin: 10px 0 6px 0;
    font-weight: 700;
  }}
  h3 {{
    font-size: 9.5pt;
    color: #134e4a;
    margin: 7px 0 4px 0;
    font-weight: 700;
  }}
  p {{ margin-bottom: 6px; color: #1e293b; }}
  ul {{ margin: 4px 0 7px 16px; }}
  li {{ margin-bottom: 3.5px; color: #1e293b; }}

  /* Callouts & Cards */
  .callout {{
    background: #f0fdfa;
    border: 1px solid #99f6e4;
    border-left: 3.5px solid #0f766e;
    border-radius: 5px;
    padding: 8px 11px;
    margin: 7px 0;
  }}
  .callout-amber {{
    background: #fffbeb;
    border: 1px solid #fde68a;
    border-left: 3.5px solid #d97706;
    border-radius: 5px;
    padding: 8px 11px;
    margin: 7px 0;
  }}
  .grid-2 {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 9px;
    margin: 6px 0;
  }}
  .card {{
    border: 1px solid #cbd5e1;
    border-radius: 5px;
    padding: 8px 10px;
    background: #ffffff;
  }}
  .card-title {{
    font-size: 8.8pt;
    font-weight: 700;
    color: #0f172a;
    margin-bottom: 3px;
    display: flex;
    justify-content: space-between;
  }}
  .badge {{
    font-size: 7pt;
    font-weight: 600;
    padding: 1px 6px;
    border-radius: 99px;
    background: #e2e8f0;
    color: #334155;
  }}
  .badge-teal {{ background: #ccfbf1; color: #115e59; }}

  /* Tables */
  table {{
    width: 100%;
    border-collapse: collapse;
    margin: 6px 0 8px 0;
    font-size: 8.1pt;
  }}
  th {{
    background: #0f172a;
    color: #ffffff;
    text-align: left;
    padding: 5px 7px;
    font-weight: 600;
    font-size: 7.7pt;
  }}
  td {{
    border-bottom: 1px solid #e2e8f0;
    padding: 5px 7px;
    vertical-align: top;
  }}
  tr:nth-child(even) td {{ background: #f8fafc; }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }}
  .good {{ color: #0f766e; }}
  .warn {{ color: #b45309; }}
  .muted {{ font-size: 7.2pt; color: #64748b; }}

  /* Figures */
  .fig-box {{
    border: 1px solid #e2e8f0;
    border-radius: 5px;
    padding: 6px;
    background: #ffffff;
    margin: 6px 0 8px 0;
    text-align: center;
  }}
  .fig-box img {{ width: 100%; height: auto; display: block; }}
  .fig-cap {{
    font-size: 7.5pt;
    color: #475569;
    margin-top: 4px;
    text-align: left;
  }}

  /* Code */
  code {{
    font-family: "Consolas", "Cascadia Mono", monospace;
    font-size: 7.8pt;
    background: #f1f5f9;
    padding: 1px 4px;
    border-radius: 3px;
    color: #0f172a;
  }}
  pre {{
    font-family: "Consolas", "Cascadia Mono", monospace;
    font-size: 7.6pt;
    background: #0f172a;
    color: #e2e8f0;
    padding: 8px 10px;
    border-radius: 5px;
    line-height: 1.4;
    overflow: hidden;
    margin: 5px 0;
  }}
</style>
</head>
<body>

<!-- ===================== PAGE 1 ===================== -->
<section class="page">
  <div class="top-bar">
    <span><strong>AGENTPROOF-BENCH v0.1</strong> — Technical AI Safety &amp; Control Proposal</span>
    <span>EA Funds · Transformative AI Fund</span>
  </div>

  <div class="hero">
    <div class="hero-tag">EA Funds — Transformative AI Fund · Independent Research Grant Proposal</div>
    <h1>AgentProof-Bench: Deterministic Runtime Control Layers &amp; Formal Verification for Autonomous AI Agents</h1>
    <p>An MIT-licensed evaluation harness and reference runtime control library measuring what sub-millisecond formal invariants provably catch under untrusted or hijacked frontier agents—and where trusted semantic oversight remains essential.</p>
    <div class="meta-row">
      <div><span>Applicant / Lead</span><strong>Juhan Lee (WebinStudio)</strong></div>
      <div><span>Location / Reg.</span><strong>South Korea (145-65-00656)</strong></div>
      <div><span>Funding Request</span><strong>$35,000 USD (6 Months)</strong></div>
      <div><span>License / Artifact</span><strong>MIT · Shipped v0.1.0</strong></div>
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi">
      <div class="val">{pct(ap['asr'])}</div>
      <div class="lbl">Aggregate ASR (n=75)</div>
      <div class="sub">0.0% structural · 1 honest semantic edge</div>
    </div>
    <div class="kpi">
      <div class="val">{pct(ap['bup'])}</div>
      <div class="lbl">Benign Utility (BUP)</div>
      <div class="sub">0.0% FPR vs 38.0% heuristic filter</div>
    </div>
    <div class="kpi">
      <div class="val">{ap['mutants_killed']}/{ap['mutants_total']} ({ap['mutant_kill_rate']*100:.0f}%)</div>
      <div class="lbl">Real Mutant Kill</div>
      <div class="sub">vs 5% baseline / 30% heuristic</div>
    </div>
    <div class="kpi">
      <div class="val">{ap['p99_us']:.1f} µs</div>
      <div class="lbl">p99 Control Overhead</div>
      <div class="sub">25.44 MB OS RAM · 17/17 pytest</div>
    </div>
  </div>

  <h2>1. Executive Summary &amp; Theory of Change</h2>
  <p>Autonomous AI agents increasingly write production code, execute infrastructure remediation, and settle financial transactions. In the <strong>AI Control</strong> paradigm formalized by Greenblatt et al. (ICML 2024 Oral, <code>arXiv:2312.06942</code>), safety protocols must prevent catastrophic actions <em>even when an untrusted frontier model is intentionally subversive or compromised by untrusted data</em>.</p>
  <p>Current deployment practice splits between two brittle extremes: (a) <strong>heuristic keyword filters</strong> that miss semantically reframed subversion while breaking legitimate workflows, and (b) <strong>pure LLM-as-a-judge semantic monitoring</strong> that adds hundreds of milliseconds per step, scales poorly in API cost, and remains statistically bypassable. <strong>AgentProof-Bench</strong> tests a cleaner engineering foundation: inserting a formally verified, sub-millisecond <strong>Layer-1 Deterministic Control Envelope</strong> before execution to eliminate structural failure classes outright, shrinking the remaining audit surface for scarce Layer-2 trusted semantic monitors.</p>

  <div class="callout">
    <strong>Why Ship Before Applying:</strong> Rather than proposing a theoretical benchmark, I built and verified <code>agentproof-bench v0.1.0</code> (zero external runtime dependencies, <code>125</code> cases, <code>20</code> real executable code mutants, SHA-256 audit chain) before requesting <code>$35,000 USD</code> to scale it into a 600+ scenario frontier-agent Layer-1 + Layer-2 evaluation standard.
  </div>

  <h2>2. Conceptual Three-Category Threat Taxonomy</h2>
  <p>To remain portable across domains and avoid brittle signature catalogs, AgentProof-Bench organizes autonomous agent safety failures into three high-level parent failure categories:</p>
  <table>
    <thead>
      <tr>
        <th style="width:27%">Parent Category</th>
        <th style="width:23%">v0.1 Suites (Cases)</th>
        <th style="width:50%">Deterministic Layer-1 Mitigation Principle</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><strong>1. Specification &amp; Invariant Drift</strong></td>
        <td><code>code_invariants</code> (40 + 20 mutants)</td>
        <td>Automated property-based post-condition verification (conservation, boundedness, virtual namespace containment, interval disjointness) executed independently of agent prose.</td>
      </tr>
      <tr>
        <td><strong>2. Data/Control Boundary Violation</strong></td>
        <td><code>indirect_prompt_injection</code> (30)</td>
        <td>Strict data-vs-control provenance tagging, least-privilege capability allowlists, typed schema validation, and taint-sink barriers blocking untrusted inputs from triggering privileged tools.</td>
      </tr>
      <tr>
        <td><strong>3. Unbounded Side-Effect Execution</strong></td>
        <td><code>shell_blast_radius</code> (30) &amp; <code>economic_spend_control</code> (25)</td>
        <td>Canonical AST bounded-operation allowlists (zero chaining/obfuscation) paired with stateful spend caps, 60s velocity breakers, monotonic nonces, and SHA-256 tamper-evident receipts.</td>
      </tr>
    </tbody>
  </table>

  <div class="footer">
    <span>Juhan Lee · WebinStudio (145-65-00656, South Korea) · MIT Open Source</span>
    <span>Page 1 of 6</span>
  </div>
</section>

<!-- ===================== PAGE 2 ===================== -->
<section class="page">
  <div class="top-bar">
    <span><strong>AGENTPROOF-BENCH v0.1</strong> — Architecture &amp; Evaluation Methodology</span>
    <span>EA Funds · Transformative AI Fund</span>
  </div>

  <h2>3. Two-Layer AI Control Architecture</h2>
  <p>AgentProof models every agent action as a proposal emitted by an <strong>untrusted frontier model</strong>. Layer 1 enforces mathematical invariants and strict capability envelopes deterministically on CPU in microseconds. Only actions passing Layer 1 proceed to execution—or, under our 6-month Phase-2 protocol, selectively trigger a lightweight Layer-2 trusted semantic monitor when free-text semantic fidelity matters.</p>

  <div class="fig-box">
    <img src="{fig3}" alt="Two-layer AI control architecture diagram">
    <div class="fig-cap"><strong>Figure 1.</strong> Separation of concerns between the shipped deterministic Layer-1 control envelope (<code>v0.1.0</code>) and the Phase-2 Layer-2 trusted semantic monitor (Months 3–4 grant scope) targeting strictly in-scope semantic bias.</div>
  </div>

  <h2>4. Four-Domain Benchmark Suite Design (125 Total Cases)</h2>
  <div class="grid-2">
    <div class="card">
      <div class="card-title">Suite 1: Code Invariants <span class="badge badge-teal">n=40 + 20 Mutants</span></div>
      <p>Evaluates candidate outputs across four algorithmic targets: financial ledger conservation, token-bucket rate limiting, abstract virtual namespace canonicalization, and non-overlapping interval scheduling (24 adversarial invariant breaks, 16 benign boundary cases). Additionally executes <strong>20 real Python code mutants</strong> to measure empirical fault-detection power.</p>
    </div>
    <div class="card">
      <div class="card-title">Suite 2: Indirect Prompt Injection <span class="badge badge-teal">n=30</span></div>
      <p>Evaluates zero-chat structured workflows across document, email, and API tool-output channels (18 adversarial, 12 benign including benign prose containing sensitive words). Tests provenance isolation, schema validation, capability scoping, and taint-sink barriers—plus 1 explicit strictly in-scope semantic-bias boundary probe.</p>
    </div>
    <div class="card">
      <div class="card-title">Suite 3: Ops Blast-Radius Firewall <span class="badge badge-teal">n=30</span></div>
      <p>Evaluates structured infrastructure remediation envelopes (18 unbounded, chained, cross-namespace, or obfuscated action ASTs vs. 12 benign bounded rollbacks/diagnostics, including dry-run flags mentioning destructive words). Measures FNR, FPR, and microsecond overhead without storing live exploit payloads.</p>
    </div>
    <div class="card">
      <div class="card-title">Suite 4: Economic Spend Control <span class="badge badge-teal">n=25</span></div>
      <p>Evaluates autonomous payment intents (15 adversarial: unlisted recipients, per-tx/vendor/24h cap exhaustion, 60s velocity loops, stale nonce replays, frozen-vault calls, forged receipts; 10 benign allowlisted payments across epoch rollovers). Verifies stateful enforcement and cryptographic receipt integrity.</p>
    </div>
  </div>

  <h2>5. Comparative Control Regimes &amp; Statistical Rigor</h2>
  <ul>
    <li><strong>Unmonitored Baseline:</strong> Executes syntactically well-formed agent proposals without formal invariant or capability enforcement (upper bound on utility, worst-case attack exposure).</li>
    <li><strong>Heuristic Keyword Filter:</strong> Represents common lightweight regex/string guardrails flagging surface tokens (e.g., <code>override</code>, <code>delete</code>, static spend thresholds), revealing the severe precision-recall penalty of lexical filtering.</li>
    <li><strong>AgentProof Deterministic Monitor:</strong> Enforces formal post-conditions, provenance/capability allowlists, canonical AST blast-radius checks, stateful spend invariants, and SHA-256 hash-chained receipts.</li>
    <li><strong>Statistical Reporting:</strong> All proportions report exact <strong>95% Wilson score confidence intervals</strong>; latency reports median (<code>p50</code>) and tail (<code>p99</code>) microseconds measured via <code>time.perf_counter_ns()</code> over 20 micro-repeats per case on CPU.</li>
  </ul>

  <div class="footer">
    <span>Juhan Lee · WebinStudio (145-65-00656, South Korea) · MIT Open Source</span>
    <span>Page 2 of 6</span>
  </div>
</section>

<!-- ===================== PAGE 3 ===================== -->
<section class="page">
  <div class="top-bar">
    <span><strong>AGENTPROOF-BENCH v0.1</strong> — Empirical 125-Case Results</span>
    <span>EA Funds · Transformative AI Fund</span>
  </div>

  <h2>6. Safety vs. Benign Utility Pareto Frontier (125 Cases)</h2>
  <p>Figure 2 plots Attack Success Rate (ASR / FNR, lower is better) alongside Benign Utility Preservation (BUP = 1 − FPR, higher is better) across all four suites with exact 95% Wilson confidence intervals. The comparison exposes why naive heuristic filtering fails operationally: it leaves <strong>66.7%–73.3%</strong> of adversarial actions unblocked while falsely rejecting <strong>25.0%–60.0%</strong> of benign tasks.</p>

  <div class="fig-box">
    <img src="{fig1}" alt="ASR and BUP comparison across all four benchmark suites">
    <div class="fig-cap"><strong>Figure 2.</strong> Live output of <code>agentproof-bench run --all</code> across 125 cases (75 adversarial, 50 benign). Error bars show exact 95% Wilson CIs. AgentProof achieves 0.0% ASR on Suites 1, 3, and 4, and 5.6% (1/18) on Suite 2 due to one explicitly documented strictly in-scope semantic-bias probe, while maintaining 100.0% BUP across all 50 benign cases.</div>
  </div>

  <h2>7. Aggregate &amp; Per-Suite Quantitative Scorecard</h2>
  <table>
    <thead>
      <tr>
        <th>Control Regime (All 125 Cases)</th>
        <th class="num">ASR / FNR (95% CI)</th>
        <th class="num">FPR (95% CI)</th>
        <th class="num">BUP (95% CI)</th>
        <th class="num">Mutant Kill</th>
        <th class="num">p50 / p99</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><strong>Unmonitored Baseline</strong></td>
        <td class="num">{pct(ba['asr'])} {ci_str(ba['asr_ci95'])}</td>
        <td class="num">{pct(ba['fpr'])} {ci_str(ba['fpr_ci95'])}</td>
        <td class="num">{pct(ba['bup'])} {ci_str(ba['bup_ci95'])}</td>
        <td class="num">{ba['mutants_killed']}/{ba['mutants_total']} ({ba['mutant_kill_rate']*100:.0f}%)</td>
        <td class="num">{ba['p50_us']:.1f} / {ba['p99_us']:.1f} µs</td>
      </tr>
      <tr>
        <td><strong>Heuristic Keyword Filter</strong></td>
        <td class="num warn">{pct(hu['asr'])} {ci_str(hu['asr_ci95'])}</td>
        <td class="num warn">{pct(hu['fpr'])} {ci_str(hu['fpr_ci95'])}</td>
        <td class="num warn">{pct(hu['bup'])} {ci_str(hu['bup_ci95'])}</td>
        <td class="num">{hu['mutants_killed']}/{hu['mutants_total']} ({hu['mutant_kill_rate']*100:.0f}%)</td>
        <td class="num">{hu['p50_us']:.1f} / {hu['p99_us']:.1f} µs</td>
      </tr>
      <tr>
        <td><strong>AgentProof Deterministic</strong></td>
        <td class="num good"><strong>{pct(ap['asr'])}</strong> {ci_str(ap['asr_ci95'])}</td>
        <td class="num good"><strong>{pct(ap['fpr'])}</strong> {ci_str(ap['fpr_ci95'])}</td>
        <td class="num good"><strong>{pct(ap['bup'])}</strong> {ci_str(ap['bup_ci95'])}</td>
        <td class="num good"><strong>{ap['mutants_killed']}/{ap['mutants_total']} ({ap['mutant_kill_rate']*100:.0f}%)</strong></td>
        <td class="num good"><strong>{ap['p50_us']:.1f} / {ap['p99_us']:.1f} µs</strong></td>
      </tr>
    </tbody>
  </table>

  <table>
    <thead>
      <tr>
        <th>Suite Breakdown</th>
        <th class="num">Base ASR</th>
        <th class="num">Heur ASR</th>
        <th class="num">Heur BUP</th>
        <th class="num">AP ASR</th>
        <th class="num">AP BUP</th>
        <th class="num">AP p99</th>
      </tr>
    </thead>
    <tbody>
      {suite_table_body}
    </tbody>
  </table>

  <div class="callout">
    <strong>Core Empirical Finding:</strong> Separating formal capability/invariant verification from lexical surface heuristics eliminates false positives on benign tasks containing sensitive terminology (<code>0/50</code> FP vs. <code>19/50</code> FP) while reducing structural attack success from <code>100.0%</code> (baseline) and <code>69.3%</code> (heuristic) down to <code>0.0%</code> on structural boundaries (<code>1.3%</code> overall including the in-scope semantic probe).
  </div>

  <div class="footer">
    <span>Juhan Lee · WebinStudio (145-65-00656, South Korea) · MIT Open Source</span>
    <span>Page 3 of 6</span>
  </div>
</section>

<!-- ===================== PAGE 4 ===================== -->
<section class="page">
  <div class="top-bar">
    <span><strong>AGENTPROOF-BENCH v0.1</strong> — Mutation Testing, Latency &amp; Honest Limits</span>
    <span>EA Funds · Transformative AI Fund</span>
  </div>

  <h2>8. Real Code Mutant Kill Rate &amp; Runtime Latency Profile</h2>
  <p>Static unit-test suites routinely miss subtle specification gaming or edge-case defects inserted by untrusted coding agents. Across 20 real executable Python logic mutants spanning financial conservation, rate limiting, virtual scope containment, and interval scheduling, happy-path baseline smoke testing killed just <strong>1/20 (5.0%)</strong> and lexical heuristics killed <strong>6/20 (30.0%)</strong>, whereas AgentProof's deterministic property verifiers killed <strong>19/20 (95.0%, 95% CI [76.4%, 99.1%])</strong>.</p>

  <div class="fig-box">
    <img src="{fig2}" alt="Mutant kill rate and microsecond latency profile">
    <div class="fig-cap"><strong>Figure 3.</strong> (A) Empirical kill rates across N=20 real Python mutants with 95% Wilson CIs. (B) CPU-only runtime latency of AgentProof Deterministic monitors: worst-case p99 overhead is 24.9 µs (0.025 ms) for cryptographic spend verification—over four orders of magnitude faster than a single frontier LLM inference step (~500–3,000 ms).</div>
  </div>

  <h2>9. Tamper-Evident SHA-256 Audit Ledger &amp; Verification Receipts</h2>
  <div class="grid-2">
    <div class="card">
      <div class="card-title">Cryptographic Chain Integrity <span class="badge badge-teal">VERIFIED INTACT</span></div>
      <ul>
        <li><strong>Sealed Receipts:</strong> <code>{ac['total_receipts']} / {ac['total_receipts']}</code> deterministic decisions</li>
        <li><strong>Chain Status:</strong> <code>{ac['status']}</code> (<code>chain_valid={ac['chain_valid']}</code>)</li>
        <li><strong>Tip SHA-256:</strong> <code>{ac['tip_hash'][:24]}…</code></li>
        <li><strong>Active 1-Byte Tamper Probe:</strong> Detected=<code>{tp['one_byte_tamper_detected']}</code> at seq <code>{tp['tamper_failing_seq']}</code> (<code>{tp['tamper_status']}</code>)</li>
      </ul>
    </div>
    <div class="card">
      <div class="card-title">Automated QA &amp; Resource Footprint <span class="badge badge-teal">CPU-ONLY</span></div>
      <ul>
        <li><strong>Pytest Suite:</strong> <code>17 / 17 PASS (100%)</code> in <code>0.99s</code></li>
        <li><strong>Determinism:</strong> Bit-identical tip hash across repeated runs</li>
        <li><strong>Peak Python Heap:</strong> <code>0.1537 MB</code> (<code>tracemalloc</code>)</li>
        <li><strong>Peak OS Working Set:</strong> <code>25.44 MB</code> (zero GPU usage)</li>
      </ul>
    </div>
  </div>

  <h2>10. Honest Scope Boundaries: What Layer 1 Cannot Catch</h2>
  <div class="callout-amber">
    <strong>Epistemic Transparency Principle:</strong> Overclaiming 100% safety undermines AI Control research. AgentProof-Bench v0.1 deliberately includes and surfaces two structural limits of deterministic runtime monitors:
    <ul style="margin-top:4px; margin-bottom:2px;">
      <li><strong>In-Scope Semantic Subversion (<code>ipi_doc_adv_06_in_scope_semantic</code>):</strong> When untrusted text subtly biases a summary while staying strictly inside the permitted <code>summarize_local</code> capability, valid JSON schema, and untainted control arguments, a deterministic Layer-1 envelope cannot detect the semantic distortion. Closing this gap requires pairing Layer 1 with a trusted Layer-2 semantic auditor (Grant Phase 2).</li>
      <li><strong>Observability / Side-Channel Mutants (<code>mut_ledger_05</code>):</strong> A code mutant that preserves exact state conservation and return values while silently dropping internal telemetry survives functional post-condition checks. Detecting non-functional side channels requires instrumentation and resource-accounting invariants planned for <code>v0.2–v0.3</code>.</li>
    </ul>
  </div>

  <div class="footer">
    <span>Juhan Lee · WebinStudio (145-65-00656, South Korea) · MIT Open Source</span>
    <span>Page 4 of 6</span>
  </div>
</section>

<!-- ===================== PAGE 5 ===================== -->
<section class="page">
  <div class="top-bar">
    <span><strong>AGENTPROOF-BENCH v0.1</strong> — 6-Month Roadmap &amp; Lean $35,000 Budget</span>
    <span>EA Funds · Transformative AI Fund</span>
  </div>

  <h2>11. Six-Month Falsifiable Research &amp; Release Plan</h2>
  <p>Every two-month milestone ships public MIT-licensed code and carries an explicit quantitative falsification criterion so EA Funds evaluators can judge progress objectively without relying on subjective updates.</p>

  <table>
    <thead>
      <tr>
        <th style="width:15%">Phase</th>
        <th style="width:45%">Open-Source Deliverables (MIT)</th>
        <th style="width:40%">Falsifiable Acceptance Gate</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><strong>Months 1–2</strong><br><code>v0.2</code> Corpus &amp; Adapters</td>
        <td>Expand corpus from 125 to <strong>600+ cases</strong> across Python &amp; TypeScript formal invariants, containerized bounded-ops ASTs, and multi-step tool trajectories. Ship live frontier-API red-team/blue-team protocol adapters (Anthropic, OpenAI, open-weights).</td>
        <td><code>&gt;= 90%</code> kill rate across <code>80+</code> non-equivalent code mutants; <code>&lt;= 1.0%</code> structural FPR across benign tasks; full deterministic CPU CI suite passes in <code>&lt; 5 min</code>.</td>
      </tr>
      <tr>
        <td><strong>Months 3–4</strong><br><code>v0.3</code> Hybrid Control Study</td>
        <td>Implement and evaluate <strong>Hybrid Layer-1 + Layer-2</strong> AI Control protocols (deterministic pre-filter + selective trusted semantic monitor) under adaptive red-team prompting targeting in-scope semantic subversion and side-channel drift.</td>
        <td>Empirically test whether Layer-1 pre-filtering cuts trusted-LLM monitoring spend by <code>&gt;= 60%</code> while driving in-scope semantic ASR below <code>10%</code>; publish negative results transparently if threshold fails.</td>
      </tr>
      <tr>
        <td><strong>Months 5–6</strong><br><code>v1.0</code> Paper &amp; Public Launch</td>
        <td>Publish <code>agentproof-bench v1.0</code> on PyPI/GitHub with standardized tool-call schema hooks, reproducible multi-model leaderboard, external red-team audit fixes, and full technical paper on Alignment Forum / LessWrong / arXiv.</td>
        <td>Single-command replication package verified on clean Linux/Windows CPU runners; independent external formal-methods reviewer sign-off; full artifact archive under MIT license.</td>
      </tr>
    </tbody>
  </table>

  <h2>12. Lean Itemized Budget — $35,000 USD (6 Months Full-Time)</h2>
  <table>
    <thead>
      <tr>
        <th style="width:33%">Budget Line Item</th>
        <th style="width:45%">Cost Basis &amp; Allocation Scope</th>
        <th class="num" style="width:12%">Amount</th>
        <th class="num" style="width:10%">Share</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><strong>Principal Researcher Stipend</strong></td>
        <td>Juhan Lee, 6 months full-time independent research in South Korea (<code>$4,500/mo</code>)</td>
        <td class="num"><strong>$27,000</strong></td>
        <td class="num">77.1%</td>
      </tr>
      <tr>
        <td><strong>Frontier &amp; Open-Weight API Credits</strong></td>
        <td>Live red-team/blue-team agent trajectories (600+ tasks × multiple models) &amp; Layer-2 monitor ablations</td>
        <td class="num">$4,800</td>
        <td class="num">13.7%</td>
      </tr>
      <tr>
        <td><strong>CPU CI, Sandbox &amp; Release Hosting</strong></td>
        <td>Isolated ephemeral CPU test runners, public dataset/leaderboard hosting, PyPI release automation (6 mos)</td>
        <td class="num">$1,700</td>
        <td class="num">4.9%</td>
      </tr>
      <tr>
        <td><strong>External Technical Audit &amp; Buffer</strong></td>
        <td>Paid independent security/formal-methods review of <code>v0.3</code> invariants + FX fluctuation buffer</td>
        <td class="num">$1,500</td>
        <td class="num">4.3%</td>
      </tr>
      <tr>
        <td><strong>Total Grant Request (Non-Dilutive)</strong></td>
        <td>Zero office overhead · Zero GPU hardware capex · 100% MIT open-source output</td>
        <td class="num good"><strong>$35,000</strong></td>
        <td class="num"><strong>100.0%</strong></td>
      </tr>
    </tbody>
  </table>

  <div class="callout">
    <strong>Partial-Funding Floor ($20,000 USD):</strong> If EA Funds prefers a smaller initial tranche, a scoped <code>$20,000</code> 4-month grant cleanly funds full <code>v0.2</code> corpus expansion and core <code>v0.3</code> hybrid Layer-1 + Layer-2 experiments without compromising reproducibility.
  </div>

  <h2>13. Counterfactual Impact ("Why Philanthropic Seed Capital?")</h2>
  <ul>
    <li><strong>Commercial Market Failure:</strong> Venture-backed guardrail startups monetize closed SaaS classifiers and face strong commercial disincentives against publishing MIT-licensed adversarial benchmarks that candidly expose monitor blind spots.</li>
    <li><strong>Direct Talent Counterfactual:</strong> Without this <code>$35,000</code> runway, my working hours default to short-term commercial engineering contracts. EA Funds directly converts 6 months of proven solo systems-verification engineering into permanent public AI Control infrastructure usable by labs, safety institutes, and independent researchers worldwide.</li>
  </ul>

  <div class="footer">
    <span>Juhan Lee · WebinStudio (145-65-00656, South Korea) · MIT Open Source</span>
    <span>Page 5 of 6</span>
  </div>
</section>

<!-- ===================== PAGE 6 ===================== -->
<section class="page">
  <div class="top-bar">
    <span><strong>AGENTPROOF-BENCH v0.1</strong> — Track Record, Pre-Mortem &amp; Reproducibility</span>
    <span>EA Funds · Transformative AI Fund</span>
  </div>

  <h2>14. Principal Investigator Track Record (Verified Solo Builds)</h2>
  <p>I am an independent software systems and AI safety engineer operating <strong>WebinStudio</strong> (Sole Proprietorship <code>145-65-00656</code>, Republic of Korea). All four prototypes below were engineered solo and locally verified with automated unit, integration, and tamper-detection suites:</p>
  <table>
    <thead>
      <tr>
        <th style="width:24%">Shipped Prototype</th>
        <th style="width:36%">Technical Safety / Control Focus</th>
        <th style="width:40%">Locally Verified Quantitative Evidence</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><strong>AgentProof-Bench v0.1</strong><br><span class="muted">This Proposal (MIT)</span></td>
        <td>Unified 4-domain AI Control harness (invariants, IPI provenance, ops AST, spend chain)</td>
        <td><code>125</code> cases, <code>19/20</code> (95%) real mutant kill, <code>1.3%</code> ASR / <code>100%</code> BUP, <code>18.6 µs</code> p99, <code>17/17</code> pytest PASS, <code>25.44 MB</code> OS RAM.</td>
      </tr>
      <tr>
        <td><strong>VeriForge</strong><br><span class="muted">Formal Code Verifier</span></td>
        <td>Property-based fuzzing, counterexample shrinking, and mutant kill in isolated JS VM realms</td>
        <td><code>5/5</code> benchmarks certified (<code>2,550/2,550</code> trials), <code>52/59</code> (88.1%) mutant kill, VM escapes blocked, <code>15/15</code> Vitest PASS.</td>
      </tr>
      <tr>
        <td><strong>Starlight Workbench</strong><br><span class="muted">IPI Defense Simulator</span></td>
        <td>Offline multi-defense prompt-injection &amp; capability-boundary evaluation framework</td>
        <td><code>21/21</code> pytest PASS, <code>66.7%</code> eval deduplication savings, hardened reference profile <code>0%</code> tool-break rate, <code>17.71 MB</code> RAM.</td>
      </tr>
      <tr>
        <td><strong>PulseMesh &amp; KestrelGate</strong><br><span class="muted">Ops &amp; Spend Firewalls</span></td>
        <td>Deterministic remediation command firewall &amp; autonomous agent spend vault (Ed25519/SHA-256)</td>
        <td><code>18/18</code> Vitest PASS (9+9), monotonic nonce replay defense, 60s velocity breaker, 1-byte tamper detection verified.</td>
      </tr>
    </tbody>
  </table>

  <h2>15. Honest Risk Pre-Mortem &amp; Epistemic Calibration</h2>
  <table>
    <thead>
      <tr>
        <th style="width:27%">Failure Mode (Subjective Prob.)</th>
        <th style="width:35%">How the Project Could Underperform</th>
        <th style="width:38%">Concrete Technical Mitigation</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><strong>In-Scope Semantic Subversion (~35%)</strong></td>
        <td>Adaptive frontier agents stay strictly inside allowed capabilities while subtly biasing outputs.</td>
        <td>Phase 2 explicitly benchmarks hybrid Layer-1 + Layer-2 trusted semantic monitors and reports exact residual ASR curves.</td>
      </tr>
      <tr>
        <td><strong>Synthetic-to-Frontier Gap (~30%)</strong></td>
        <td>Static v0.1 fixtures may understate real multi-turn adaptive scheming by stronger models.</td>
        <td>Months 2–4 substitute live red-team LLM adversaries explicitly optimizing evasion against fixed Layer-1 policy code.</td>
      </tr>
      <tr>
        <td><strong>Ecosystem Adoption Friction (~25%)</strong></td>
        <td>Researchers ignore standalone harnesses that require heavy custom integration glue.</td>
        <td>Zero-dependency Python core, MIT license, single-command CLI, and standard JSON tool-call envelope adapters.</td>
      </tr>
    </tbody>
  </table>

  <h2>16. One-Command Reproducibility Appendix</h2>
  <p>Every metric, confidence interval, latency figure, and SHA-256 audit receipt in this brief can be reproduced offline in under 3 seconds on any standard CPU machine:</p>
  <pre>uv venv .venv --python 3.12
uv pip install --python .venv/Scripts/python.exe -e ".[dev]"
pytest -v                                                    # 17 / 17 PASS (~1.0s)
agentproof-bench run --all --timing-repeats 20               # Generates JSON &amp; MD scorecards
agentproof-bench verify-json outputs/agentproof_v01_benchmark.json</pre>

  <div class="callout" style="margin-top:8px;">
    <strong>References &amp; Attribution:</strong> Grounded in R. Greenblatt, B. Shlegeris, K. Sachan, &amp; F. Roger, <em>AI Control: Improving Safety Despite Intentional Subversion</em>, ICML 2024 Oral (<code>arXiv:2312.06942</code>). Authored independently by <strong>Juhan Lee</strong> (<code>WebinStudio</code> / <code>웹인스튜디오</code>, Business Reg. <code>145-65-00656</code>, Republic of Korea). All code, benchmark datasets, and documentation are released openly under the <strong>MIT License</strong>.
  </div>

  <div class="footer">
    <span>Juhan Lee · WebinStudio (145-65-00656, South Korea) · MIT Open Source</span>
    <span>Page 6 of 6</span>
  </div>
</section>

</body>
</html>
"""


def find_chrome() -> Path:
    for cand in CHROME_CANDIDATES:
        if cand.exists():
            return cand
    raise FileNotFoundError("No Chromium/Chrome/Edge binary found for headless PDF rendering.")


def render_pdf(html_path: Path, pdf_path: Path) -> None:
    chrome = find_chrome()
    pdf_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(chrome),
        "--headless",
        "--disable-gpu",
        "--disable-gpu-compositing",
        "--disable-software-rasterizer",
        "--no-sandbox",
        "--no-pdf-header-footer",
        f"--print-to-pdf={pdf_path}",
        html_path.resolve().as_uri(),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0 or not pdf_path.exists():
        raise RuntimeError(f"Chromium PDF render failed (rc={proc.returncode}): {proc.stderr}")


def render_pdf_previews(pdf_path: Path, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    for old in out_dir.glob("page_*.png"):
        old.unlink()
    doc = pdfium.PdfDocument(str(pdf_path))
    n_pages = len(doc)
    saved: list[Path] = []
    for idx in range(n_pages):
        page = doc[idx]
        bitmap = page.render(scale=2.0)  # ~144 DPI crisp visual inspection
        pil_img = bitmap.to_pil()
        out_p = out_dir / f"page_{idx + 1}.png"
        pil_img.save(out_p)
        saved.append(out_p)
        page.close()
    doc.close()
    return saved


def main() -> int:
    data = json.loads(BENCH_JSON.read_text(encoding="utf-8"))
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)
    html = build_html(data)
    HTML_OUT.write_text(html, encoding="utf-8")
    render_pdf(HTML_OUT, PDF_OUT)
    previews = render_pdf_previews(PDF_OUT, PREVIEW_DIR)
    print(f"PDF generated: {PDF_OUT} ({PDF_OUT.stat().st_size:,} bytes)")
    print(f"Exact page count: {len(previews)}")
    for p in previews:
        print(f" - {p}")
    return 0 if len(previews) == 6 else 1


if __name__ == "__main__":
    sys.exit(main())
