"""Validate JSON result invariants, CSV export, and README headline consistency."""
from __future__ import annotations

import csv
import io
import json
import unittest
from pathlib import Path

from pqtls.export import detect_schema, rows_to_csv

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "results"
README = ROOT / "README.md"


class ResultsIntegrityTests(unittest.TestCase):
    def test_all_results_json_load_and_export_csv(self) -> None:
        json_files = sorted(RESULTS_DIR.glob("*.json"))
        self.assertGreaterEqual(len(json_files), 5)
        for path in json_files:
            with self.subTest(file=path.name):
                data = json.loads(path.read_text(encoding="utf-8"))
                self.assertIn("environment", data)
                self.assertIn("results", data)
                self.assertGreater(len(data["results"]), 0)
                if "tcp-segments" in path.name:
                    continue
                schema = detect_schema(data)
                self.assertIn(schema, {"matrix", "chains", "wan", "rustls", "compression"})
                exported = rows_to_csv(data)
                parsed = list(csv.reader(io.StringIO(exported)))
                self.assertGreater(len(parsed), 1)

    def test_readme_headlines_match_json_datasets(self) -> None:
        readme = README.read_text(encoding="utf-8")
        linux = json.loads((RESULTS_DIR / "linux-openssl-3.5.10.json").read_text(encoding="utf-8"))
        by_key = {(r["signature"], r["group"]): r for r in linux["results"]}

        ecdsa_x = by_key[("ecdsa-p256", "X25519")]["handshake"]["bytes_read"]
        mldsa65_x = by_key[("mldsa65", "X25519")]["handshake"]["bytes_read"]
        self.assertIn(f"{ecdsa_x:,} B", readme)
        self.assertIn(f"{mldsa65_x:,} B", readme)

        chains = json.loads(
            (RESULTS_DIR / "linux-openssl-3.5.10-chains.json").read_text(encoding="utf-8")
        )
        by_lbl = {r["label"]: r for r in chains["results"]}
        ca1_bytes = by_lbl["ML-DSA-65 (+1 CA)"]["handshake"]["bytes_read"]
        self.assertEqual(ca1_bytes, 15_837)
        self.assertTrue(by_lbl["ML-DSA-65 (+1 CA)"]["exceeds_iw10"])
        self.assertIn(f"{ca1_bytes:,} B", readme)

        wan = json.loads(
            (RESULTS_DIR / "linux-openssl-3.5.10-wan.json").read_text(encoding="utf-8")
        )
        wby_lbl = {r["label"]: r for r in wan["results"]}
        leaf_ta = wby_lbl["ML-DSA-65 · X25519MLKEM768 (leaf)"]["profiles"]["transatlantic_100ms"][
            "p50_ms"
        ]
        ca1_ta = wby_lbl["ML-DSA-65 · X25519MLKEM768 (+1 CA)"]["profiles"]["transatlantic_100ms"][
            "p50_ms"
        ]
        self.assertIn(f"{leaf_ta:.1f} ms", readme)
        self.assertIn(f"{ca1_ta:.1f} ms", readme)
        self.assertIn(f"+{ca1_ta - leaf_ta:.1f} ms", readme)


if __name__ == "__main__":
    unittest.main()
