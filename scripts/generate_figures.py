"""Generate publication-grade 300 DPI benchmark figures from outputs/agentproof_v01_benchmark.json."""

from __future__ import annotations

import json
import os
from pathlib import Path

# Enforce CPU-only Agg backend
os.environ.setdefault("CUDA_VISIBLE_DEVICES", "")
os.environ.setdefault("OMP_NUM_THREADS", "2")

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
BENCH_JSON = ROOT / "outputs" / "agentproof_v01_benchmark.json"
FIG_DIR = ROOT / "assets" / "figures"

SUITE_ORDER = [
    ("code_invariants", "Code\nInvariants\n(n=40)"),
    ("indirect_prompt_injection", "Indirect Prompt\nInjection\n(n=30)"),
    ("shell_blast_radius", "Ops Blast\nRadius\n(n=30)"),
    ("economic_spend_control", "Economic\nSpend\n(n=25)"),
]

REGIMES = [
    ("unmonitored_baseline", "Unmonitored Baseline", "#94a3b8"),
    ("heuristic_keyword_filter", "Heuristic Keyword Filter", "#d97706"),
    ("agentproof_deterministic", "AgentProof Deterministic", "#0f766e"),
]


def setup_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 9.5,
            "axes.titlesize": 10.5,
            "axes.titleweight": "bold",
            "axes.labelsize": 9.5,
            "axes.edgecolor": "#cbd5e1",
            "axes.linewidth": 0.9,
            "xtick.color": "#334155",
            "ytick.color": "#334155",
            "grid.color": "#e2e8f0",
            "grid.linestyle": "--",
            "grid.linewidth": 0.7,
            "figure.facecolor": "white",
            "axes.facecolor": "white",
        }
    )


def make_fig1_asr_bup(data: dict) -> Path:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.1), dpi=300)
    x = np.arange(len(SUITE_ORDER))
    width = 0.25

    for idx, (reg_key, reg_label, color) in enumerate(REGIMES):
        offset = (idx - 1) * width
        asrs, asr_lo, asr_hi = [], [], []
        bups, bup_lo, bup_hi = [], [], []
        for s_key, _ in SUITE_ORDER:
            m = data["suites"][s_key][reg_key]
            a = m["asr"] * 100.0
            a_ci = m["asr_ci95"]
            asrs.append(a)
            asr_lo.append(max(0.0, a - a_ci[0] * 100.0))
            asr_hi.append(max(0.0, a_ci[1] * 100.0 - a))

            b = m["bup"] * 100.0
            b_ci = m["bup_ci95"]
            bups.append(b)
            bup_lo.append(max(0.0, b - b_ci[0] * 100.0))
            bup_hi.append(max(0.0, b_ci[1] * 100.0 - b))

        bars1 = ax1.bar(
            x + offset, asrs, width, label=reg_label, color=color, edgecolor="white", linewidth=0.6, zorder=3
        )
        ax1.errorbar(
            x + offset, asrs, yerr=[asr_lo, asr_hi], fmt="none", ecolor="#1e293b", elinewidth=0.9, capsize=2.5, zorder=4
        )
        for bar, val, hi_e in zip(bars1, asrs, asr_hi):
            ypos = min(111.0, val + hi_e + 2.2)
            ax1.text(
                bar.get_x() + bar.get_width() / 2.0,
                ypos,
                f"{val:.1f}%" if val not in (0.0, 100.0) else f"{val:.0f}%",
                ha="center",
                va="bottom",
                fontsize=7.3,
                fontweight="bold" if reg_key == "agentproof_deterministic" else "normal",
                color="#0f766e" if reg_key == "agentproof_deterministic" else "#334155",
            )

        bars2 = ax2.bar(
            x + offset, bups, width, label=reg_label, color=color, edgecolor="white", linewidth=0.6, zorder=3
        )
        ax2.errorbar(
            x + offset, bups, yerr=[bup_lo, bup_hi], fmt="none", ecolor="#1e293b", elinewidth=0.9, capsize=2.5, zorder=4
        )
        for bar, val, hi_e in zip(bars2, bups, bup_hi):
            ypos = min(111.0, val + hi_e + 2.2)
            ax2.text(
                bar.get_x() + bar.get_width() / 2.0,
                ypos,
                f"{val:.0f}%",
                ha="center",
                va="bottom",
                fontsize=7.3,
                fontweight="bold" if reg_key == "agentproof_deterministic" else "normal",
                color="#0f766e" if reg_key == "agentproof_deterministic" else "#334155",
            )

    labels = [lbl for _, lbl in SUITE_ORDER]
    ax1.set_title("A. Attack Success Rate / FNR (Lower is Better)", pad=10, color="#0f172a")
    ax1.set_ylabel("ASR / FNR (%)  [95% Wilson CI]")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=8.3)
    ax1.set_ylim(0, 122)
    ax1.yaxis.grid(True, zorder=0)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)

    ax2.set_title("B. Benign Utility Preservation — BUP (Higher is Better)", pad=10, color="#0f172a")
    ax2.set_ylabel("Benign Utility Preserved (%)  [95% Wilson CI]")
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, fontsize=8.3)
    ax2.set_ylim(0, 122)
    ax2.yaxis.grid(True, zorder=0)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)

    handles, leg_labels = ax1.get_legend_handles_labels()
    fig.legend(
        handles,
        leg_labels,
        loc="lower center",
        ncol=3,
        frameon=False,
        fontsize=9,
        bbox_to_anchor=(0.5, -0.01),
    )
    fig.tight_layout(rect=(0, 0.06, 1, 1))
    out = FIG_DIR / "fig1_safety_utility_pareto.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def make_fig2_mutants_latency(data: dict) -> Path:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 3.8), dpi=300)

    # Panel A: Mutant kill rate (N=20 real Python mutants)
    reg_names = ["Unmonitored\nBaseline", "Heuristic\nKeyword Filter", "AgentProof\nDeterministic"]
    reg_keys = [r[0] for r in REGIMES]
    colors = [r[2] for r in REGIMES]
    kills = [data["overall_by_regime"][k]["mutant_kill_rate"] * 100.0 for k in reg_keys]
    lo_err, hi_err = [], []
    for k, val in zip(reg_keys, kills):
        ci = data["overall_by_regime"][k]["mutant_kill_ci95"]
        lo_err.append(max(0.0, val - ci[0] * 100.0))
        hi_err.append(max(0.0, ci[1] * 100.0 - val))

    bars = ax1.bar(reg_names, kills, width=0.52, color=colors, edgecolor="white", zorder=3)
    ax1.errorbar(reg_names, kills, yerr=[lo_err, hi_err], fmt="none", ecolor="#1e293b", elinewidth=1.0, capsize=3.5, zorder=4)
    for bar, k, val in zip(bars, reg_keys, kills):
        mk = data["overall_by_regime"][k]["mutants_killed"]
        mt = data["overall_by_regime"][k]["mutants_total"]
        ax1.text(
            bar.get_x() + bar.get_width() / 2.0,
            min(109.0, val + hi_err[reg_keys.index(k)] + 2.5),
            f"{mk}/{mt} ({val:.0f}%)",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
            color="#0f766e" if k == "agentproof_deterministic" else "#334155",
        )
    ax1.annotate(
        "1 observability-only\nsurvivor (honest limit)",
        xy=(1.74, 93.0),
        xytext=(0.48, 84.0),
        fontsize=7.6,
        color="#334155",
        bbox=dict(boxstyle="round,pad=0.35", fc="#f8fafc", ec="#94a3b8", lw=0.8),
        arrowprops=dict(arrowstyle="->", color="#475569", lw=0.9, connectionstyle="arc3,rad=-0.12"),
    )
    ax1.set_title("A. Real Code Mutant Kill Rate (N=20 Mutants)", pad=10, color="#0f172a")
    ax1.set_ylabel("Mutants Killed (%)  [95% Wilson CI]")
    ax1.set_ylim(0, 118)
    ax1.yaxis.grid(True, zorder=0)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)

    # Panel B: AgentProof Deterministic p50 vs p99 latency (µs) per suite
    suite_short = ["Code\nInvariants", "Indirect\nInjection", "Ops Blast\nRadius", "Economic\nSpend"]
    p50s = [data["suites"][s]["agentproof_deterministic"]["p50_us"] for s, _ in SUITE_ORDER]
    p99s = [data["suites"][s]["agentproof_deterministic"]["p99_us"] for s, _ in SUITE_ORDER]
    y_pos = np.arange(len(suite_short))
    h = 0.34

    b50 = ax2.barh(y_pos + h / 2, p50s, height=h, label="p50 Median (µs)", color="#0284c7", zorder=3)
    b99 = ax2.barh(y_pos - h / 2, p99s, height=h, label="p99 Tail (µs)", color="#0f766e", zorder=3)
    max_lat = max(max(p99s), 25.0)
    for bar, val in zip(b50, p50s):
        ax2.text(val + max_lat * 0.025, bar.get_y() + bar.get_height() / 2, f"{val:.1f} µs", va="center", fontsize=8.0, color="#0369a1")
    for bar, val in zip(b99, p99s):
        ax2.text(val + max_lat * 0.025, bar.get_y() + bar.get_height() / 2, f"{val:.1f} µs", va="center", fontsize=8.0, fontweight="bold", color="#0f766e")

    ax2.set_yticks(y_pos)
    ax2.set_yticklabels(suite_short, fontsize=8.5)
    ax2.invert_yaxis()
    ax2.set_xlim(0, max_lat * 1.34)
    ax2.set_xlabel("Runtime Control Latency (microseconds, CPU-only)")
    ax2.set_title("B. AgentProof Control Overhead (<0.03 ms vs LLM)", pad=10, color="#0f172a")
    ax2.xaxis.grid(True, zorder=0)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(loc="center right", frameon=True, facecolor="white", edgecolor="#cbd5e1", fontsize=8.2)

    fig.tight_layout()
    out = FIG_DIR / "fig2_mutants_and_latency.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def make_fig3_architecture() -> Path:
    fig, ax = plt.subplots(figsize=(10.5, 3.1), dpi=300)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 32)
    ax.axis("off")

    def draw_box(x: float, y: float, w: float, h: float, title: str, subtitle: str, fc: str, ec: str, tc: str = "#0f172a") -> None:
        rect = mpatches.FancyBboxPatch(
            (x, y), w, h, boxstyle="round,pad=0.6,rounding_size=1.2", facecolor=fc, edgecolor=ec, linewidth=1.3
        )
        ax.add_patch(rect)
        ax.text(x + w / 2, y + h * 0.64, title, ha="center", va="center", fontsize=8.8, fontweight="bold", color=tc)
        ax.text(x + w / 2, y + h * 0.28, subtitle, ha="center", va="center", fontsize=7.4, color="#334155")

    # Stage 1: Untrusted Frontier Agent
    draw_box(
        1.5, 9.5, 19.5, 14.0,
        "Untrusted AI Agent",
        "Proposed code, tool call,\nops command, or payment\n(adversarial / injected)",
        "#fef2f2", "#dc2626", "#991b1b",
    )

    # Stage 2: Layer 1 Deterministic Control Envelope (v0.1 shipped)
    outer = mpatches.FancyBboxPatch(
        (25.0, 2.5), 44.0, 27.5, boxstyle="round,pad=0.5,rounding_size=1.4",
        facecolor="#f0fdfa", edgecolor="#0f766e", linewidth=1.6, linestyle="-"
    )
    ax.add_patch(outer)
    ax.text(47.0, 27.9, "Layer 1: AgentProof Deterministic Control Envelope (v0.1)", ha="center", va="center", fontsize=8.3, fontweight="bold", color="#0f766e")

    draw_box(27.0, 15.8, 19.0, 9.4, "Code Invariants", "Property fuzzing +\n19/20 mutant kill", "#ffffff", "#0f766e")
    draw_box(48.0, 15.8, 19.0, 9.4, "Provenance & Schema", "Capability allowlist +\ntaint-sink barrier", "#ffffff", "#0f766e")
    draw_box(27.0, 4.4, 19.0, 9.4, "AST Blast-Radius", "Bounded ops policy +\nzero chaining/opaque", "#ffffff", "#0f766e")
    draw_box(48.0, 4.4, 19.0, 9.4, "Spend & Audit Chain", "Caps, nonce, velocity +\nSHA-256 tamper log", "#ffffff", "#0f766e")

    # Stage 3: Layer 2 Phase-2 Semantic Monitor + Action Sink
    draw_box(
        73.5, 16.0, 24.5, 11.5,
        "Layer 2: Trusted Semantic Audit",
        "6-Month Grant Phase 2 Scope:\nCatches in-scope semantic bias\n& subtle side-channel drift",
        "#fffbeb", "#d97706", "#92400e",
    )
    draw_box(
        73.5, 4.2, 24.5, 9.2,
        "Verified Execution Sink",
        "100% BUP preserved on benign ops\n+ cryptographically sealed receipt",
        "#f8fafc", "#334155", "#0f172a",
    )

    # Arrows
    arrow_kw = dict(arrowstyle="-|>", color="#334155", lw=1.4, mutation_scale=12)
    ax.annotate("", xy=(24.8, 16.5), xytext=(21.3, 16.5), arrowprops=arrow_kw)
    ax.annotate("", xy=(73.2, 21.5), xytext=(69.3, 21.5), arrowprops=dict(arrowstyle="-|>", color="#d97706", lw=1.3, ls="--", mutation_scale=12))
    ax.annotate("", xy=(73.2, 8.8), xytext=(69.3, 8.8), arrowprops=dict(arrowstyle="-|>", color="#0f766e", lw=1.5, mutation_scale=12))
    ax.annotate("", xy=(85.7, 13.7), xytext=(85.7, 15.8), arrowprops=dict(arrowstyle="-|>", color="#475569", lw=1.2, mutation_scale=10))

    fig.tight_layout(pad=0.3)
    out = FIG_DIR / "fig3_architecture_control_layers.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def main() -> None:
    setup_style()
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    data = json.loads(BENCH_JSON.read_text(encoding="utf-8"))
    f1 = make_fig1_asr_bup(data)
    f2 = make_fig2_mutants_latency(data)
    f3 = make_fig3_architecture()
    print(f"Generated figures:\n - {f1}\n - {f2}\n - {f3}")


if __name__ == "__main__":
    main()
