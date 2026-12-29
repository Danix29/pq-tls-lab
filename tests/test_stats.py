"""Tests for pqtls.stats nonparametric helpers and WAN IW10 significance."""
from __future__ import annotations

import json
import statistics
import unittest
from pathlib import Path

from pqtls.stats import bootstrap_ci, cv_percent, iqr, mann_whitney_u, summarize_wan

RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"
LINUX_WAN = RESULTS_DIR / "linux-openssl-3.5.10-wan.json"


class StatsTests(unittest.TestCase):
    def test_iqr_and_cv(self) -> None:
        vals = [1.0, 2.0, 3.0, 4.0, 5.0]
        self.assertAlmostEqual(iqr(vals), 2.0)
        self.assertAlmostEqual(cv_percent([10.0, 10.0, 10.0]), 0.0)
        self.assertGreater(cv_percent([10.0, 20.0]), 40.0)
        self.assertEqual(cv_percent([42.0]), 0.0)

    def test_bootstrap_ci_deterministic_and_brackets_median(self) -> None:
        vals = [100.0, 101.0, 102.0, 103.0, 104.0, 105.0, 106.0]
        a = bootstrap_ci(vals, statistics.median, n_resamples=500, seed=7)
        b = bootstrap_ci(vals, statistics.median, n_resamples=500, seed=7)
        self.assertEqual(a, b)
        med, lo, hi = a
        self.assertEqual(med, 103.0)
        self.assertLessEqual(lo, med)
        self.assertGreaterEqual(hi, med)

    def test_mann_whitney_separated_and_identical(self) -> None:
        res = mann_whitney_u([1, 2, 3, 4, 5], [10, 11, 12, 13, 14])
        self.assertEqual(res.u_stat, 0.0)
        self.assertLess(res.p_value, 0.02)
        self.assertAlmostEqual(res.rank_biserial_r, -1.0)

        same = mann_whitney_u([5, 5, 5], [5, 5, 5])
        self.assertEqual(same.p_value, 1.0)
        self.assertEqual(same.rank_biserial_r, 0.0)

    def test_wan_iw10_cliff_is_statistically_significant(self) -> None:
        if not LINUX_WAN.exists():
            self.skipTest("WAN results not generated")
        data = json.loads(LINUX_WAN.read_text(encoding="utf-8"))
        by_label = {r["label"]: r for r in data["results"]}
        xs = [
            float(t["syn_to_finished_ms"])
            for t in by_label["ML-DSA-65 · X25519MLKEM768 (leaf)"]["profiles"][
                "transatlantic_100ms"
            ]["trials"]
        ]
        ys = [
            float(t["syn_to_finished_ms"])
            for t in by_label["ML-DSA-65 · X25519MLKEM768 (+1 CA)"]["profiles"][
                "transatlantic_100ms"
            ]["trials"]
        ]
        res = mann_whitney_u(xs, ys)
        self.assertEqual(res.u_stat, 0.0)
        self.assertLess(res.p_value, 0.01)
        md = summarize_wan(data)
        self.assertIn("Transatlantic (100 ms, 0% loss)", md)
        self.assertIn("Mann–Whitney U", md)


if __name__ == "__main__":
    unittest.main()
