"""Unit tests for the L3 TUN WAN benchmark packet tracker and formatters."""
from __future__ import annotations

import struct
import unittest

from scripts.wan_bench import HandshakeTracker, parse_ipv4_tcp, percentile, to_markdown


def _pkt(src_port: int, dst_port: int, flags: int, payload_len: int) -> bytes:
    tcp_len = 20 + payload_len
    total_len = 20 + tcp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 0, 0, 64, 6, 0,
        b"\x0a\x63\x00\x01", b"\x0a\x63\x00\x02",
    )
    tcp_hdr = struct.pack(
        "!HHLLBBHHH",
        src_port, dst_port, 0, 0, 5 << 4, flags, 65535, 0, 0,
    )
    return ip_hdr + tcp_hdr + (b"\x00" * payload_len)


class WanTrackerTests(unittest.TestCase):
    def test_parse_ipv4_tcp_rejects_non_tcp_or_short(self) -> None:
        self.assertIsNone(parse_ipv4_tcp(b"short"))
        udp_ip = bytearray(_pkt(12345, 443, 0x02, 0))
        udp_ip[9] = 17  # UDP
        self.assertIsNone(parse_ipv4_tcp(bytes(udp_ip)))

    def test_one_burst_handshake_excludes_post_handshake(self) -> None:
        tr = HandshakeTracker(rtt_s=0.100)
        tr.observe("c2s", _pkt(50000, 4443, 0x02, 0), 0.000)       # SYN
        tr.observe("s2c", _pkt(4443, 50000, 0x12, 0), 0.050)       # SYN-ACK
        tr.observe("c2s", _pkt(50000, 4443, 0x18, 1388), 0.100)    # ClientHello
        for i in range(8):
            tr.observe("s2c", _pkt(4443, 50000, 0x10, 1448), 0.153 + i * 0.0001)
        tr.observe("c2s", _pkt(50000, 4443, 0x18, 52), 0.205)      # client Finished
        # Post-handshake NewSessionTicket must be ignored.
        tr.observe("s2c", _pkt(4443, 50000, 0x18, 250), 0.260)

        self.assertAlmostEqual(tr.syn_to_finished_ms or 0.0, 205.0, places=3)
        self.assertAlmostEqual(tr.ch_to_finished_ms or 0.0, 105.0, places=3)
        self.assertEqual(tr.client_flight1_segs, 1)
        self.assertEqual(tr.client_flight1_bytes, 1388)
        self.assertEqual(tr.server_flight_segs, 8)
        self.assertEqual(tr.server_flight_bytes, 8 * 1448)
        self.assertEqual(tr.server_bursts, 1)

    def test_two_burst_iw10_and_two_seg_client_hello(self) -> None:
        tr = HandshakeTracker(rtt_s=0.100)
        tr.observe("c2s", _pkt(50001, 4443, 0x02, 0), 1.000)       # SYN
        tr.observe("c2s", _pkt(50001, 4443, 0x10, 1448), 1.100)    # CH seg 1
        tr.observe("c2s", _pkt(50001, 4443, 0x18, 389), 1.101)     # CH seg 2
        for i in range(10):
            tr.observe("s2c", _pkt(4443, 50001, 0x10, 1448), 1.153 + i * 0.0001)
        # Second burst one RTT later after ACK opens cwnd.
        tr.observe("s2c", _pkt(4443, 50001, 0x10, 1448), 1.255)
        tr.observe("s2c", _pkt(4443, 50001, 0x18, 1200), 1.256)
        tr.observe("c2s", _pkt(50001, 4443, 0x18, 52), 1.306)      # client Finished

        self.assertAlmostEqual(tr.syn_to_finished_ms or 0.0, 306.0, places=3)
        self.assertEqual(tr.client_flight1_segs, 2)
        self.assertEqual(tr.client_flight1_bytes, 1837)
        self.assertEqual(tr.server_flight_segs, 12)
        self.assertEqual(tr.server_bursts, 2)
        self.assertEqual(tr.max_seg_bytes, 1448)

    def test_percentile_and_markdown(self) -> None:
        self.assertEqual(percentile([10.0, 20.0, 30.0, 40.0, 50.0], 90), 50.0)
        self.assertEqual(percentile([float(x) for x in range(1, 11)], 90), 9.0)
        md = to_markdown({
            "results": [{
                "label": "ML-DSA-65 · X25519MLKEM768 (+1 CA)",
                "profiles": {
                    "lan_1ms": {"p50_ms": 10.2},
                    "regional_25ms": {"p50_ms": 82.5},
                    "transatlantic_100ms": {
                        "p50_ms": 306.3,
                        "median_server_bursts": 2.0,
                        "median_server_segs": 12.0,
                    },
                    "mobile_60ms_1pct": {"p50_ms": 192.1, "p90_ms": 350.4},
                },
            }]
        })
        self.assertIn("306.3 ms", md)
        self.assertIn("192.1 (350.4) ms", md)
        self.assertIn("| 2 | 12 |", md)


if __name__ == "__main__":
    unittest.main()
