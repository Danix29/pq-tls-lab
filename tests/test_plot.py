"""The chart generator must produce well-formed SVGs whose bar totals match the data."""
import json
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from pqtls.plot import (
    GROUPS,
    SIGS,
    chains_svg,
    client_svg,
    segments,
    stack_comparison_svg,
    svg,
    throughput_svg,
    wan_latency_svg,
)

RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"
WIN_RESULTS = RESULTS_DIR / "windows-openssl-3.5.6.json"
LINUX_RESULTS = RESULTS_DIR / "linux-openssl-3.5.10.json"
LINUX_CHAINS = RESULTS_DIR / "linux-openssl-3.5.10-chains.json"
LINUX_WAN = RESULTS_DIR / "linux-openssl-3.5.10-wan.json"
LINUX_RUSTLS = RESULTS_DIR / "linux-openssl-vs-rustls.json"


class Plot(unittest.TestCase):
    def setUp(self) -> None:
        data = json.loads(WIN_RESULTS.read_text(encoding="utf-8"))
        self.env = data.get("environment")
        self.results = {(r["signature"], r["group"]): r for r in data["results"]}

    def test_segments_add_up_to_bytes_read(self) -> None:
        for key, r in self.results.items():
            with self.subTest(key=key):
                self.assertEqual(sum(segments(r)), r["handshake"]["bytes_read"])

    def test_svg_is_well_formed_in_both_themes(self) -> None:
        for theme in ("light", "dark"):
            with self.subTest(theme=theme):
                text = svg(self.results, theme, env=self.env)
                root = ET.fromstring(text)
                titles = [t.text for t in root.iter("{http://www.w3.org/2000/svg}title")]
                # 4 segments per bar, one bar per (signature, group).
                self.assertEqual(len(titles), 4 * len(SIGS) * len(GROUPS))
                self.assertIn("IW10 (14.6 KB)", text)

    def test_client_and_throughput_svgs_well_formed(self) -> None:
        for theme in ("light", "dark"):
            with self.subTest(theme=theme):
                c_text = client_svg(self.results, theme, env=self.env)
                ET.fromstring(c_text)
                self.assertIn("1,220 B", c_text)
                self.assertIn("1,460 B", c_text)
                t_text = throughput_svg(self.results, theme, env=self.env)
                ET.fromstring(t_text)
                self.assertIn("median", t_text)

    def test_linux_datasets_and_chains_svg(self) -> None:
        if not LINUX_RESULTS.exists() or not LINUX_CHAINS.exists():
            self.skipTest("Linux results not generated yet")
        ldata = json.loads(LINUX_RESULTS.read_text(encoding="utf-8"))
        lres = {(r["signature"], r["group"]): r for r in ldata["results"]}
        cdata = json.loads(LINUX_CHAINS.read_text(encoding="utf-8"))
        for theme in ("light", "dark"):
            with self.subTest(theme=theme):
                ET.fromstring(svg(lres, theme, env=ldata.get("environment")))
                ET.fromstring(client_svg(lres, theme, env=ldata.get("environment")))
                ET.fromstring(throughput_svg(lres, theme, env=ldata.get("environment")))
                ch_text = chains_svg(cdata["results"], theme, env=cdata.get("environment"))
                ET.fromstring(ch_text)
                self.assertIn("IW10 (14,600 B)", ch_text)

    def test_wan_latency_svg_well_formed(self) -> None:
        if not LINUX_WAN.exists():
            self.skipTest("Linux WAN results not generated yet")
        wdata = json.loads(LINUX_WAN.read_text(encoding="utf-8"))
        for theme in ("light", "dark"):
            with self.subTest(theme=theme):
                w_text = wan_latency_svg(wdata, theme)
                ET.fromstring(w_text)
                self.assertIn("2 RTT (200 ms)", w_text)
                self.assertIn("3 RTT (300 ms)", w_text)
                self.assertIn("Mobile (60 ms, 1% loss)", w_text)

    def test_stack_comparison_svg_well_formed(self) -> None:
        if not LINUX_RUSTLS.exists():
            self.skipTest("rustls comparison results not generated yet")
        rdata = json.loads(LINUX_RUSTLS.read_text(encoding="utf-8"))
        for theme in ("light", "dark"):
            with self.subTest(theme=theme):
                s_text = stack_comparison_svg(rdata, theme)
                ET.fromstring(s_text)
                self.assertIn("rustls", s_text)
                self.assertIn("OpenSSL", s_text)


if __name__ == "__main__":
    unittest.main()
