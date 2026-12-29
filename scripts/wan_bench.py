#!/usr/bin/env python3
"""Emulated WAN TLS 1.3 latency and packet-loss benchmark over L3 TUN + ip netns.

Preserves real Linux kernel TCP behavior (IW10, MSS 1,448 B with timestamps, no veth TSO)
without requiring the `sch_netem` kernel module. Runs inside Docker with:
    docker run --rm --cap-add NET_ADMIN --cap-add SYS_ADMIN --device /dev/net/tun \\
      -v "$PWD:/lab" -w /lab --entrypoint python3 pq-tls-lab \\
      scripts/wan_bench.py --stdout-json
"""
from __future__ import annotations

import argparse
import asyncio
import fcntl
import json
import math
import os
import random
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pqtls.certs import make_credential  # noqa: E402
from pqtls.openssl import OpenSSL, find_openssl  # noqa: E402

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000

CLI_NS = "pqtls_cli"
SRV_NS = "pqtls_srv"
CLI_DEV = "tun_cli"
SRV_DEV = "tun_srv"
CLI_IP = "10.99.0.1"
SRV_IP = "10.99.0.2"
MTU = 1500
BASE_PORT = 4443


@dataclass(frozen=True)
class Scenario:
    label: str
    alg: str
    intermediates: int
    group: str


@dataclass(frozen=True)
class Profile:
    key: str
    label: str
    rtt_ms: float
    loss_pct: float
    trials: int


SCENARIOS: tuple[Scenario, ...] = (
    Scenario("ECDSA P-256 · X25519 (leaf)", "ecdsa-p256", 0, "X25519"),
    Scenario("ECDSA P-256 · X25519MLKEM768 (leaf)", "ecdsa-p256", 0, "X25519MLKEM768"),
    Scenario("ECDSA P-256 · MLKEM1024 (leaf)", "ecdsa-p256", 0, "MLKEM1024"),
    Scenario("ML-DSA-65 · X25519MLKEM768 (leaf)", "mldsa65", 0, "X25519MLKEM768"),
    Scenario("ML-DSA-65 · X25519MLKEM768 (+1 CA)", "mldsa65", 1, "X25519MLKEM768"),
    Scenario("ML-DSA-65 · X25519MLKEM768 (+2 CAs)", "mldsa65", 2, "X25519MLKEM768"),
    Scenario("ML-DSA-87 · X25519MLKEM768 (+1 CA)", "mldsa87", 1, "X25519MLKEM768"),
)

PROFILES: tuple[Profile, ...] = (
    Profile("lan_1ms", "LAN (1 ms, 0% loss)", 1.0, 0.0, 5),
    Profile("regional_25ms", "Regional (25 ms, 0% loss)", 25.0, 0.0, 5),
    Profile("transatlantic_100ms", "Transatlantic (100 ms, 0% loss)", 100.0, 0.0, 5),
    Profile("mobile_60ms_1pct", "Mobile (60 ms, 1% loss)", 60.0, 1.0, 25),
)


@dataclass(frozen=True)
class ParsedTCP:
    src_port: int
    dst_port: int
    flags: int
    payload_len: int


def parse_ipv4_tcp(pkt: bytes) -> ParsedTCP | None:
    """Parse IPv4 + TCP header fields from a raw L3 TUN packet."""
    if len(pkt) < 40 or (pkt[0] >> 4) != 4 or pkt[9] != 6:
        return None
    ihl = (pkt[0] & 0x0F) * 4
    if ihl < 20 or len(pkt) < ihl + 20:
        return None
    total_len = struct.unpack_from("!H", pkt, 2)[0]
    if total_len < ihl + 20 or total_len > len(pkt):
        total_len = len(pkt)
    src_port, dst_port = struct.unpack_from("!HH", pkt, ihl)
    doff = (pkt[ihl + 12] >> 4) * 4
    if doff < 20 or ihl + doff > total_len:
        return None
    flags = pkt[ihl + 13]
    return ParsedTCP(
        src_port=src_port,
        dst_port=dst_port,
        flags=flags,
        payload_len=total_len - ihl - doff,
    )


@dataclass
class HandshakeTracker:
    """Tracks one TLS 1.3 handshake from TCP SYN to client Finished."""

    rtt_s: float
    client_port: int | None = None
    t_syn: float | None = None
    t_client_hello: float | None = None
    t_finished: float | None = None
    seen_s2c_data: bool = False
    seen_c2s_finished: bool = False
    client_flight1_segs: int = 0
    client_flight1_bytes: int = 0
    server_flight_segs: int = 0
    server_flight_bytes: int = 0
    max_seg_bytes: int = 0
    dropped_packets: int = 0
    server_times: list[float] = field(default_factory=list)

    def reset(self, rtt_s: float) -> None:
        self.rtt_s = rtt_s
        self.client_port = None
        self.t_syn = None
        self.t_client_hello = None
        self.t_finished = None
        self.seen_s2c_data = False
        self.seen_c2s_finished = False
        self.client_flight1_segs = 0
        self.client_flight1_bytes = 0
        self.server_flight_segs = 0
        self.server_flight_bytes = 0
        self.max_seg_bytes = 0
        self.dropped_packets = 0
        self.server_times.clear()

    def observe(self, direction: str, pkt: bytes, now: float) -> None:
        tcp = parse_ipv4_tcp(pkt)
        if tcp is None:
            return
        syn = bool(tcp.flags & 0x02)
        ack = bool(tcp.flags & 0x10)

        if direction == "c2s":
            if self.client_port is None:
                if syn and not ack:
                    self.client_port = tcp.src_port
                    self.t_syn = now
                return
            if tcp.src_port != self.client_port:
                return
            if tcp.payload_len > 0:
                if not self.seen_s2c_data:
                    if self.t_client_hello is None:
                        self.t_client_hello = now
                    self.client_flight1_segs += 1
                    self.client_flight1_bytes += tcp.payload_len
                elif not self.seen_c2s_finished:
                    self.seen_c2s_finished = True
                    self.t_finished = now
        elif direction == "s2c":
            if self.client_port is None or tcp.dst_port != self.client_port:
                return
            if tcp.payload_len > 0 and not self.seen_c2s_finished:
                self.seen_s2c_data = True
                self.server_flight_segs += 1
                self.server_flight_bytes += tcp.payload_len
                if tcp.payload_len > self.max_seg_bytes:
                    self.max_seg_bytes = tcp.payload_len
                self.server_times.append(now)

    @property
    def syn_to_finished_ms(self) -> float | None:
        if self.t_syn is None or self.t_finished is None:
            return None
        return (self.t_finished - self.t_syn) * 1000.0

    @property
    def ch_to_finished_ms(self) -> float | None:
        if self.t_client_hello is None or self.t_finished is None:
            return None
        return (self.t_finished - self.t_client_hello) * 1000.0

    @property
    def server_bursts(self) -> int:
        if not self.server_times:
            return 0
        if self.rtt_s < 0.020:
            return 1
        gap = 0.4 * self.rtt_s
        return 1 + sum(
            1
            for a, b in zip(self.server_times, self.server_times[1:], strict=False)
            if (b - a) >= gap
        )


def percentile(values: list[float], pct: float) -> float:
    """Nearest-rank percentile for a non-empty list of floats."""
    if not values:
        raise ValueError("percentile requires at least one value")
    ordered = sorted(values)
    rank = max(1, min(len(ordered), math.ceil((pct / 100.0) * len(ordered))))
    return ordered[rank - 1]


def _open_tun(name: str) -> int:
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    ifr = struct.pack("16sH", name.encode("ascii"), IFF_TUN | IFF_NO_PI)
    fcntl.ioctl(fd, TUNSETIFF, ifr)
    return fd


def _sh(*cmd: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


def _setup_netns() -> tuple[int, int]:
    for ns in (CLI_NS, SRV_NS):
        _sh("ip", "netns", "del", ns, check=False)
    fd_cli = _open_tun(CLI_DEV)
    fd_srv = _open_tun(SRV_DEV)
    _sh("ip", "netns", "add", CLI_NS)
    _sh("ip", "netns", "add", SRV_NS)
    _sh("ip", "link", "set", CLI_DEV, "netns", CLI_NS)
    _sh("ip", "link", "set", SRV_DEV, "netns", SRV_NS)
    _sh("ip", "netns", "exec", CLI_NS, "ip", "addr", "add", f"{CLI_IP}/30", "dev", CLI_DEV)
    _sh("ip", "netns", "exec", CLI_NS, "ip", "link", "set", CLI_DEV, "mtu", str(MTU), "up")
    _sh("ip", "netns", "exec", SRV_NS, "ip", "addr", "add", f"{SRV_IP}/30", "dev", SRV_DEV)
    _sh("ip", "netns", "exec", SRV_NS, "ip", "link", "set", SRV_DEV, "mtu", str(MTU), "up")
    return fd_cli, fd_srv


def _cleanup_netns(fd_cli: int | None, fd_srv: int | None) -> None:
    for fd in (fd_cli, fd_srv):
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    for ns in (CLI_NS, SRV_NS):
        _sh("ip", "netns", "del", ns, check=False)


class TunLinkEmulator:
    """Forwards IPv4 packets between two TUN fds with FIFO delay and seeded loss."""

    def __init__(
        self, loop: asyncio.AbstractEventLoop, fd_cli: int, fd_srv: int, seed: int
    ) -> None:
        self.loop = loop
        self.fd_cli = fd_cli
        self.fd_srv = fd_srv
        self.rng = random.Random(seed)
        self.one_way_s = 0.0
        self.loss_prob = 0.0
        self.tracker = HandshakeTracker(rtt_s=0.0)
        self._last_deliver: dict[str, float] = {"c2s": 0.0, "s2c": 0.0}
        self._pending: list[asyncio.TimerHandle] = []

    def start(self) -> None:
        self.loop.add_reader(self.fd_cli, self._on_readable, "c2s", self.fd_cli, self.fd_srv)
        self.loop.add_reader(self.fd_srv, self._on_readable, "s2c", self.fd_srv, self.fd_cli)

    def stop(self) -> None:
        self.cancel_pending()
        self.loop.remove_reader(self.fd_cli)
        self.loop.remove_reader(self.fd_srv)

    def cancel_pending(self) -> None:
        for h in self._pending:
            h.cancel()
        self._pending.clear()
        self._last_deliver["c2s"] = 0.0
        self._last_deliver["s2c"] = 0.0

    def configure(self, rtt_ms: float, loss_pct: float) -> None:
        self.cancel_pending()
        self.one_way_s = (rtt_ms / 1000.0) / 2.0
        self.loss_prob = loss_pct / 100.0
        self.tracker.reset(rtt_ms / 1000.0)

    def _on_readable(self, direction: str, src_fd: int, dst_fd: int) -> None:
        while True:
            try:
                pkt = os.read(src_fd, 65535)
            except BlockingIOError:
                break
            now = self.loop.time()
            self.tracker.observe(direction, pkt, now)
            if self.loss_prob > 0.0 and self.rng.random() < self.loss_prob:
                self.tracker.dropped_packets += 1
                continue
            deliver_at = max(now + self.one_way_s, self._last_deliver[direction])
            self._last_deliver[direction] = deliver_at
            delay = deliver_at - now
            if delay <= 0.0:
                self._write_pkt(dst_fd, pkt)
            else:
                handle = self.loop.call_at(deliver_at, self._write_pkt, dst_fd, pkt)
                self._pending.append(handle)

    @staticmethod
    def _write_pkt(dst_fd: int, pkt: bytes) -> None:
        try:
            os.write(dst_fd, pkt)
        except OSError:
            pass


async def _wait_server_port(port: int, timeout: float = 10.0) -> None:
    hex_port = f":{port:04X}"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        proc = _sh("ip", "netns", "exec", SRV_NS, "cat", "/proc/net/tcp", check=False)
        if proc.returncode == 0 and hex_port in proc.stdout:
            return
        await asyncio.sleep(0.05)
    raise RuntimeError(f"s_server did not bind port {port} within {timeout}s")


async def _run_single_trial(
    ossl: OpenSSL,
    emulator: TunLinkEmulator,
    profile: Profile,
    port: int,
    ca_file: Path | None,
    group: str,
) -> dict[str, Any]:
    emulator.configure(profile.rtt_ms, profile.loss_pct)
    # Flush cached cwnd/RTT so every handshake starts with a fresh IW10.
    _sh("ip", "netns", "exec", SRV_NS, "ip", "tcp_metrics", "flush")
    _sh("ip", "netns", "exec", CLI_NS, "ip", "tcp_metrics", "flush")

    cli_args = [
        "ip", "netns", "exec", CLI_NS,
        str(ossl.path), "s_client",
        "-connect", f"{SRV_IP}:{port}",
        "-tls1_3", "-groups", group,
    ]
    if ca_file is not None:
        cli_args.extend(["-CAfile", str(ca_file), "-verify_return_error"])

    proc = await asyncio.create_subprocess_exec(
        *cli_args,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(b""), timeout=15.0)
    except TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise RuntimeError(f"s_client timed out ({profile.key}, port {port})") from exc
    if proc.returncode != 0:
        raise RuntimeError(
            f"s_client failed ({proc.returncode}): {out.decode(errors='replace')[-600:]}"
        )

    tr = emulator.tracker
    syn_fin = tr.syn_to_finished_ms
    ch_fin = tr.ch_to_finished_ms
    if syn_fin is None or ch_fin is None:
        raise RuntimeError(f"incomplete TCP tracking for {profile.key}")

    emulator.cancel_pending()
    return {
        "syn_to_finished_ms": round(syn_fin, 2),
        "ch_to_finished_ms": round(ch_fin, 2),
        "client_flight1_segs": tr.client_flight1_segs,
        "client_flight1_bytes": tr.client_flight1_bytes,
        "server_flight_segs": tr.server_flight_segs,
        "server_flight_bytes": tr.server_flight_bytes,
        "server_bursts": tr.server_bursts,
        "max_seg_bytes": tr.max_seg_bytes,
        "dropped_packets": tr.dropped_packets,
    }


def _summarize(trials: list[dict[str, Any]]) -> dict[str, Any]:
    syn_ms = [float(t["syn_to_finished_ms"]) for t in trials]
    ch_ms = [float(t["ch_to_finished_ms"]) for t in trials]
    return {
        "p50_ms": round(statistics.median(syn_ms), 2),
        "p90_ms": round(percentile(syn_ms, 90), 2),
        "min_ms": round(min(syn_ms), 2),
        "max_ms": round(max(syn_ms), 2),
        "ch_to_fin_p50_ms": round(statistics.median(ch_ms), 2),
        "median_server_segs": float(statistics.median([t["server_flight_segs"] for t in trials])),
        "median_server_bursts": float(statistics.median([t["server_bursts"] for t in trials])),
        "median_client_segs": float(statistics.median([t["client_flight1_segs"] for t in trials])),
        "max_seg_bytes": max(int(t["max_seg_bytes"]) for t in trials),
        "trials_with_drop": sum(1 for t in trials if int(t["dropped_packets"]) > 0),
        "total_drops": sum(int(t["dropped_packets"]) for t in trials),
        "trials": trials,
    }


def to_markdown(data: dict[str, Any]) -> str:
    """Format WAN benchmark results into a concise Markdown table."""
    lines = [
        "| Scenario | LAN 1 ms | Regional 25 ms | Transatlantic 100 ms | Bursts (100 ms) "
        "| Server segs (100 ms) | Mobile 60 ms, 1% loss p50 (p90) |",
        "|---|--:|--:|--:|--:|--:|--:|",
    ]
    for row in data["results"]:
        p = row["profiles"]
        lan = p.get("lan_1ms")
        reg = p.get("regional_25ms")
        ta = p.get("transatlantic_100ms")
        mob = p.get("mobile_60ms_1pct")
        lan_s = f"{lan['p50_ms']:.1f} ms" if lan else "—"
        reg_s = f"{reg['p50_ms']:.1f} ms" if reg else "—"
        ta_s = f"{ta['p50_ms']:.1f} ms" if ta else "—"
        bursts_s = f"{int(ta['median_server_bursts'])}" if ta else "—"
        segs_s = f"{int(ta['median_server_segs'])}" if ta else "—"
        mob_s = f"{mob['p50_ms']:.1f} ({mob['p90_ms']:.1f}) ms" if mob else "—"
        lines.append(
            f"| {row['label']} | {lan_s} | {reg_s} | {ta_s} | {bursts_s} | {segs_s} | {mob_s} |"
        )
    return "\n".join(lines) + "\n"


async def run_benchmark(seed: int) -> dict[str, Any]:
    ossl = await find_openssl()
    loop = asyncio.get_running_loop()
    fd_cli: int | None = None
    fd_srv: int | None = None
    emulator: TunLinkEmulator | None = None
    results: list[dict[str, Any]] = []

    try:
        fd_cli, fd_srv = _setup_netns()
        emulator = TunLinkEmulator(loop, fd_cli, fd_srv, seed=seed)
        emulator.start()

        with tempfile.TemporaryDirectory(prefix="pqtls-wan-") as td:
            workdir = Path(td)
            for idx, sc in enumerate(SCENARIOS):
                cred = await make_credential(ossl, sc.alg, workdir, intermediates=sc.intermediates)
                port = BASE_PORT + idx
                srv_args = [
                    "ip", "netns", "exec", SRV_NS,
                    str(ossl.path), "s_server",
                    "-accept", f"{SRV_IP}:{port}",
                    "-cert", str(cred.cert), "-key", str(cred.key),
                    "-tls1_3", "-groups", sc.group, "-www", "-quiet",
                ]
                if cred.cert_chain is not None:
                    srv_args.extend(["-cert_chain", str(cred.cert_chain)])

                srv = await asyncio.create_subprocess_exec(
                    *srv_args,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.PIPE,
                )
                try:
                    await _wait_server_port(port)
                    prof_out: dict[str, Any] = {}
                    for prof in PROFILES:
                        trials = []
                        for _ in range(prof.trials):
                            trials.append(
                                await _run_single_trial(
                                    ossl, emulator, prof, port, cred.ca_file, sc.group
                                )
                            )
                        summary = _summarize(trials)
                        prof_out[prof.key] = summary
                        print(
                            f"{sc.label:38s}  {prof.key:20s}  "
                            f"p50={summary['p50_ms']:6.1f}  p90={summary['p90_ms']:6.1f} ms  "
                            f"segs={summary['median_server_segs']:4.1f}  "
                            f"bursts={summary['median_server_bursts']:.0f}  "
                            f"drops={summary['total_drops']}",
                            file=sys.stderr,
                            flush=True,
                        )
                    results.append({
                        "label": sc.label,
                        "signature": sc.alg,
                        "intermediates": sc.intermediates,
                        "group": sc.group,
                        "chain_der_len": cred.chain_der_len,
                        "profiles": prof_out,
                    })
                finally:
                    srv.terminate()
                    try:
                        await asyncio.wait_for(srv.wait(), timeout=5.0)
                    except TimeoutError:
                        srv.kill()
                        await srv.wait()
    finally:
        if emulator is not None:
            emulator.stop()
        _cleanup_netns(fd_cli, fd_srv)

    return {
        "environment": {
            "date_utc": datetime.now(UTC).isoformat(),
            "openssl": ossl.version,
            "python": sys.version.split()[0],
            "emulator": "L3 /dev/net/tun + ip netns (pure stdlib, FIFO delay, seeded drop)",
            "mtu": MTU,
            "seed": seed,
            "tcp_metrics_flushed_per_trial": True,
            "profiles": [
                {
                    "key": p.key,
                    "label": p.label,
                    "rtt_ms": p.rtt_ms,
                    "loss_pct": p.loss_pct,
                    "trials": p.trials,
                }
                for p in PROFILES
            ],
            "note": (
                "Measures real Linux kernel TCP SYN -> client TLS Finished over MTU-1500 TUN "
                "interfaces (no TSO coalescing; max_seg_bytes matches effective MSS 1,448 B). "
                "Server bursts count groups separated by >= 0.4 * RTT (for RTT >= 20 ms). "
                "Post-handshake NewSessionTicket messages are excluded once client Finished "
                "leaves the client namespace."
            ),
        },
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--stdout-json", action="store_true")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    data = asyncio.run(run_benchmark(seed=args.seed))
    if args.stdout_json:
        print(json.dumps(data, indent=2))
        return 0
    out_base = args.out or (ROOT / "results" / "linux-openssl-3.5.10-wan")
    out_json = out_base.with_suffix(".json")
    out_md = out_base.with_suffix(".md")
    out_json.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    out_md.write_text(to_markdown(data), encoding="utf-8")
    print(f"Wrote {out_json} and {out_md}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
