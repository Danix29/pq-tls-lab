"""Stdlib-only nonparametric statistics for handshake latency and throughput datasets.

Usage:
    python3 -m pqtls.stats --wan results/linux-openssl-3.5.10-wan.json \
        --matrix results/linux-openssl-3.5.10.json
"""
from __future__ import annotations

import argparse
import json
import math
import random
import statistics
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class MannWhitneyResult:
    u_stat: float
    z_score: float
    p_value: float
    rank_biserial_r: float
    n1: int
    n2: int


def _quantile(sorted_vals: Sequence[float], q: float) -> float:
    if not sorted_vals:
        raise ValueError("values must be non-empty")
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    pos = (len(sorted_vals) - 1) * q
    lo = math.floor(pos)
    hi = math.ceil(pos)
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def iqr(values: Sequence[float]) -> float:
    """Return the interquartile range (Q3 - Q1) using linear interpolation."""
    if not values:
        raise ValueError("values must be non-empty")
    s = sorted(float(v) for v in values)
    return _quantile(s, 0.75) - _quantile(s, 0.25)


def cv_percent(values: Sequence[float]) -> float:
    """Return the coefficient of variation (sample stdev / mean * 100%)."""
    if len(values) < 2:
        return 0.0
    vals = [float(v) for v in values]
    mean = statistics.fmean(vals)
    if mean == 0.0:
        return 0.0
    return 100.0 * statistics.stdev(vals) / abs(mean)


def bootstrap_ci(
    values: Sequence[float],
    stat: Callable[[Sequence[float]], float] = statistics.median,
    *,
    n_resamples: int = 2000,
    alpha: float = 0.05,
    seed: int = 42,
) -> tuple[float, float, float]:
    """Return (point_estimate, ci_low, ci_high) via seeded percentile bootstrap."""
    if not values:
        raise ValueError("values must be non-empty")
    if not (0.0 < alpha < 1.0):
        raise ValueError(f"alpha must be in (0, 1); got {alpha}")
    vals = [float(v) for v in values]
    point = float(stat(vals))
    if len(vals) == 1:
        return point, point, point
    rng = random.Random(seed)
    n = len(vals)
    samples = sorted(
        float(stat([vals[rng.randrange(n)] for _ in range(n)])) for _ in range(n_resamples)
    )
    return point, _quantile(samples, alpha / 2.0), _quantile(samples, 1.0 - alpha / 2.0)


def mann_whitney_u(xs: Sequence[float], ys: Sequence[float]) -> MannWhitneyResult:
    """Two-sided Mann–Whitney U test with tie correction and rank-biserial effect size."""
    n1, n2 = len(xs), len(ys)
    if n1 == 0 or n2 == 0:
        raise ValueError("both samples must be non-empty")
    combined = sorted([(float(v), 0) for v in xs] + [(float(v), 1) for v in ys], key=lambda p: p[0])
    n = n1 + n2

    # Assign average ranks for ties.
    rank_sum_x = 0.0
    tie_counts: Counter[float] = Counter()
    i = 0
    while i < n:
        j = i + 1
        while j < n and combined[j][0] == combined[i][0]:
            j += 1
        avg_rank = 0.5 * ((i + 1) + j)
        count = j - i
        if count > 1:
            tie_counts[combined[i][0]] = count
        for k in range(i, j):
            if combined[k][1] == 0:
                rank_sum_x += avg_rank
        i = j

    u1 = rank_sum_x - n1 * (n1 + 1) / 2.0
    u_mean = n1 * n2 / 2.0
    tie_corr = sum(t**3 - t for t in tie_counts.values())
    var_denom = n * (n - 1) if n > 1 else 1
    u_var = (n1 * n2 / 12.0) * ((n + 1) - tie_corr / var_denom)
    if u_var <= 0.0:
        return MannWhitneyResult(u1, 0.0, 1.0, 0.0, n1, n2)
    z = (u1 - u_mean) / math.sqrt(u_var)
    p = math.erfc(abs(z) / math.sqrt(2.0))
    # Rank-biserial correlation: r = 2*U1/(n1*n2) - 1 (negative means xs < ys).
    r = (2.0 * u1) / (n1 * n2) - 1.0
    return MannWhitneyResult(u1, z, p, r, n1, n2)


def _fmt_p(p: float) -> str:
    if p < 1e-4:
        return f"{p:.2e}"
    return f"{p:.4f}"


def summarize_wan(wan_data: dict[str, Any]) -> str:
    by_label = {str(r["label"]): r for r in wan_data["results"]}
    leaf_row = by_label.get("ML-DSA-65 · X25519MLKEM768 (leaf)")
    ca1_row = by_label.get("ML-DSA-65 · X25519MLKEM768 (+1 CA)")
    if not leaf_row or not ca1_row:
        raise ValueError("WAN dataset missing ML-DSA-65 leaf / +1 CA rows")

    lines = [
        "### WAN `IW10` cliff: `ML-DSA-65 (leaf)` vs `ML-DSA-65 (+1 CA)`",
        "",
        "| Profile | Leaf p50 (95% CI) | +1 CA p50 (95% CI) | Δ p50 | n₁ / n₂ "
        "| Mann–Whitney U | p-value | Effect r |",
        "|---|--:|--:|--:|--:|--:|--:|--:|",
    ]
    for profile, label in (
        ("regional_25ms", "Regional (25 ms, 0% loss)"),
        ("transatlantic_100ms", "Transatlantic (100 ms, 0% loss)"),
        ("mobile_60ms_1pct", "Mobile (60 ms, 1% loss)"),
    ):
        if profile not in leaf_row["profiles"] or profile not in ca1_row["profiles"]:
            continue
        xs = [float(t["syn_to_finished_ms"]) for t in leaf_row["profiles"][profile]["trials"]]
        ys = [float(t["syn_to_finished_ms"]) for t in ca1_row["profiles"][profile]["trials"]]
        lp, llo, lhi = bootstrap_ci(xs)
        cp, clo, chi = bootstrap_ci(ys)
        mw = mann_whitney_u(xs, ys)
        lines.append(
            f"| {label} | {lp:.1f} ms ({llo:.1f}–{lhi:.1f}) | {cp:.1f} ms ({clo:.1f}–{chi:.1f}) "
            f"| +{cp - lp:.1f} ms | {mw.n1} / {mw.n2} | {mw.u_stat:.1f} | {_fmt_p(mw.p_value)} "
            f"| {mw.rank_biserial_r:+.2f} |"
        )
    return "\n".join(lines)


def summarize_matrix(matrix_data: dict[str, Any]) -> str:
    cvs: list[tuple[float, str, str, float, float]] = []
    for r in matrix_data["results"]:
        runs = r.get("runs") or []
        rates = [
            float(run["connections"]) / float(run["wall_seconds"])
            for run in runs
            if float(run.get("wall_seconds", 0.0)) > 0.0
        ]
        if len(rates) >= 2:
            cvs.append(
                (
                    cv_percent(rates),
                    str(r["signature"]),
                    str(r["group"]),
                    statistics.median(rates),
                    iqr(rates),
                )
            )
    if not cvs:
        return ""
    cvs.sort(reverse=True)
    med_cv = statistics.median(c[0] for c in cvs)
    lines = [
        "",
        f"### Loopback throughput dispersion (median CV: {med_cv:.2f}% across {len(cvs)} pairs)",
        "",
        "| Highest-noise pair | Median hs/s | IQR hs/s | CV % |",
        "|---|--:|--:|--:|",
    ]
    for cv, sig, grp, med, q_range in cvs[:5]:
        lines.append(f"| `{sig}` · `{grp}` | {med:.1f} | {q_range:.1f} | {cv:.2f}% |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    doc = (__doc__ or "").splitlines()[0]
    ap = argparse.ArgumentParser(prog="python3 -m pqtls.stats", description=doc)
    ap.add_argument("--wan", type=Path, help="WAN JSON from scripts/wan_bench.py")
    ap.add_argument("--matrix", type=Path, help="Matrix JSON from pqtls.bench")
    args = ap.parse_args(argv)
    if not args.wan and not args.matrix:
        ap.error("pass at least one of --wan or --matrix")
    parts: list[str] = []
    if args.wan:
        parts.append(summarize_wan(json.loads(args.wan.read_text(encoding="utf-8"))))
    if args.matrix:
        parts.append(summarize_matrix(json.loads(args.matrix.read_text(encoding="utf-8"))))
    print("\n".join(p for p in parts if p))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
