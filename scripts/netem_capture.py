"""Capture and parse TCP segments for TLS 1.3 handshakes across a Docker bridge (MTU 1500).

Also supports optional `tc netem` shaping when the host kernel exposes `sch_netem`.
Pure Python stdlib PCAP/Ethernet/IPv4/TCP parser — requires only `tcpdump` and OpenSSL >= 3.5.

Modes:
  python3 scripts/netem_capture.py local  [--out FILE] [--keep-pcaps DIR] [--netem "..."]
  python3 scripts/netem_capture.py server   (used by docker-compose.netem.yml)
  python3 scripts/netem_capture.py client   (used by docker-compose.netem.yml)
"""
from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pqtls.certs import make_credential
from pqtls.handshake import parse_s_client, parse_verify_code
from pqtls.openssl import OpenSSL, find_openssl

# (label, leaf_alg, intermediates, ca_alg, group)
CAPTURE_SCENARIOS: tuple[tuple[str, str, int, str | None, str], ...] = (
    ("ECDSA P-256 · X25519 (leaf)", "ecdsa-p256", 0, None, "X25519"),
    ("ECDSA P-256 · X25519MLKEM768 (leaf)", "ecdsa-p256", 0, None, "X25519MLKEM768"),
    ("ECDSA P-256 · MLKEM1024 (leaf)", "ecdsa-p256", 0, None, "MLKEM1024"),
    ("ECDSA P-256 · SecP384r1MLKEM1024 (leaf)", "ecdsa-p256", 0, None, "SecP384r1MLKEM1024"),
    ("ML-DSA-65 · X25519MLKEM768 (leaf)", "mldsa65", 0, None, "X25519MLKEM768"),
    ("ML-DSA-65 · X25519MLKEM768 (+1 CA)", "mldsa65", 1, "mldsa65", "X25519MLKEM768"),
    ("ML-DSA-87 · X25519MLKEM768 (+1 CA)", "mldsa87", 1, "mldsa87", "X25519MLKEM768"),
)

IW10_SEGMENTS = 10


@dataclass(frozen=True)
class PcapStats:
    client_mss: int | None
    server_mss: int | None
    effective_mss: int | None
    tcp_timestamps: bool
    tso_observed: bool
    client_data_packets: int
    server_data_packets: int
    client_first_flight_wire_segs: int
    server_flight_wire_segs: int
    client_tcp_payload_bytes: int
    server_tcp_payload_bytes: int
    server_flight_bytes: int
    exceeds_iw10_segments: bool


def _parse_tcp_options(options: bytes) -> tuple[int | None, bool]:
    i = 0
    mss: int | None = None
    has_ts = False
    while i < len(options):
        kind = options[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        if i + 1 >= len(options):
            break
        length = options[i + 1]
        if length < 2 or i + length > len(options):
            break
        if kind == 2 and length == 4:
            mss = int(struct.unpack("!H", options[i + 2 : i + 4])[0])
        elif kind == 8 and length == 10:
            has_ts = True
        i += length
    return mss, has_ts


def parse_pcap_tcp(pcap_path: Path, server_port: int) -> PcapStats:
    """Parse a libpcap Ethernet/Linux-SLL capture and count TCP data segments for one handshake."""
    data = pcap_path.read_bytes()
    if len(data) < 24:
        raise ValueError(f"pcap too short: {len(data)} bytes")
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic in (0xA1B2C3D4, 0xA1B23C4D):
        endian = "<"
    elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
        endian = ">"
    else:
        raise ValueError(f"unsupported pcap magic: {magic:#x}")

    linktype = struct.unpack_from(f"{endian}I", data, 20)[0]
    if linktype == 1:  # Ethernet
        l2_len, ethertype_off = 14, 12
    elif linktype == 113:  # Linux cooked SLL
        l2_len, ethertype_off = 16, 14
    elif linktype == 276:  # Linux cooked SLL2
        l2_len, ethertype_off = 20, 0
    else:
        raise ValueError(f"unsupported linktype: {linktype}")

    off = 24
    client_mss: int | None = None
    server_mss: int | None = None
    tcp_timestamps = False
    c_pkts: list[int] = []
    s_pkts: list[int] = []
    c_first_pkts: list[int] = []
    s_flight_pkts: list[int] = []
    seen_server_data = False
    seen_client_after_server = False

    while off + 16 <= len(data):
        _ts_s, _ts_u, incl_len, _orig_len = struct.unpack_from(f"{endian}IIII", data, off)
        off += 16
        pkt = data[off : off + incl_len]
        off += incl_len
        if len(pkt) < l2_len + 20:
            continue
        if struct.unpack_from("!H", pkt, ethertype_off)[0] != 0x0800:  # IPv4
            continue
        ip = pkt[l2_len:]
        ihl = (ip[0] & 0x0F) * 4
        total_len = struct.unpack_from("!H", ip, 2)[0]
        if ip[9] != 6 or total_len < ihl + 20:
            continue
        tcp = ip[ihl:total_len]
        src_port, dst_port, _seq, _ack, data_off_flags = struct.unpack_from("!HHIIH", tcp, 0)
        tcp_hdr_len = ((data_off_flags >> 12) & 0x0F) * 4
        flags = data_off_flags & 0x3F
        if tcp_hdr_len < 20 or tcp_hdr_len > len(tcp):
            continue
        syn = bool(flags & 0x02)
        payload_len = len(tcp) - tcp_hdr_len
        from_server = src_port == server_port
        from_client = dst_port == server_port
        if not (from_server or from_client):
            continue

        if syn:
            mss, has_ts = _parse_tcp_options(tcp[20:tcp_hdr_len])
            if has_ts:
                tcp_timestamps = True
            if from_server and server_mss is None:
                server_mss = mss
            elif from_client and client_mss is None:
                client_mss = mss

        if payload_len > 0:
            if from_client:
                c_pkts.append(payload_len)
                if not seen_server_data:
                    c_first_pkts.append(payload_len)
                else:
                    seen_client_after_server = True
            else:
                s_pkts.append(payload_len)
                seen_server_data = True
                if not seen_client_after_server:
                    s_flight_pkts.append(payload_len)

    base_mss = min(m for m in (client_mss, server_mss) if m is not None) if (
        client_mss is not None or server_mss is not None
    ) else None
    eff_mss = (base_mss - 12) if (base_mss is not None and tcp_timestamps) else base_mss

    def wire_segs(pkts: list[int]) -> int:
        if not eff_mss or eff_mss <= 0:
            return len(pkts)
        return sum(math.ceil(p / eff_mss) for p in pkts)

    tso_observed = bool(eff_mss and any(p > eff_mss for p in (*c_pkts, *s_pkts)))
    s_flight_segs = wire_segs(s_flight_pkts)
    return PcapStats(
        client_mss=client_mss,
        server_mss=server_mss,
        effective_mss=eff_mss,
        tcp_timestamps=tcp_timestamps,
        tso_observed=tso_observed,
        client_data_packets=len(c_pkts),
        server_data_packets=len(s_pkts),
        client_first_flight_wire_segs=wire_segs(c_first_pkts),
        server_flight_wire_segs=s_flight_segs,
        client_tcp_payload_bytes=sum(c_pkts),
        server_tcp_payload_bytes=sum(s_pkts),
        server_flight_bytes=sum(s_flight_pkts),
        exceeds_iw10_segments=s_flight_segs > IW10_SEGMENTS,
    )


def _apply_netem(dev: str, netem_args: str) -> None:
    if not netem_args.strip():
        return
    cmd = ["tc", "qdisc", "replace", "dev", dev, "root", "netem", *netem_args.split()]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"tc netem unavailable on this kernel ({' '.join(cmd)}): "
            f"{(proc.stderr or proc.stdout).strip()}"
        )


def _clear_netem(dev: str) -> None:
    subprocess.run(["tc", "qdisc", "del", "dev", dev, "root"], capture_output=True)


def _iface_mtu(dev: str) -> int | None:
    p = Path(f"/sys/class/net/{dev}/mtu")
    return int(p.read_text().strip()) if p.exists() else None


def to_markdown(rows: list[dict[str, object]]) -> str:
    lines = [
        "| Scenario | Group | Eff. MSS | ClientHello segs | Server flight segs "
        "| Server flight B | Server TLS B | IW10 (10 segs) |",
        "|---|---|--:|--:|--:|--:|--:|---|",
    ]
    for r in rows:
        p = r["pcap"]
        assert isinstance(p, dict)
        eff = f"{p['effective_mss']} B" if p["effective_mss"] else "—"
        s_segs = int(p["server_flight_wire_segs"])
        unit = "seg" if s_segs == 1 else "segs"
        iw10 = (
            f"Exceeds ({s_segs} {unit})"
            if p["exceeds_iw10_segments"]
            else f"Fits ({s_segs} {unit})"
        )
        lines.append(
            f"| {r['label']} | {r['group']} | {eff} "
            f"| {p['client_first_flight_wire_segs']} | {s_segs} "
            f"| {p['server_flight_bytes']:,} | {r['tls_server_bytes']:,} | {iw10} |"
        )
    return "\n".join(lines) + "\n"


async def _wait_port(host: str, port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            await asyncio.sleep(0.05)
    raise RuntimeError(f"server {host}:{port} not listening within {timeout}s")


async def _run_client_scenario(
    openssl: OpenSSL,
    host: str,
    port: int,
    label: str,
    alg: str,
    intermediates: int,
    ca_alg: str | None,
    group: str,
    iface: str,
    ca_file: Path | None,
    pcap_path: Path,
) -> dict[str, object]:
    tcpdump = await asyncio.create_subprocess_exec(
        "tcpdump", "-i", iface, "-n", "-s", "0", "--immediate-mode", "-U", "-w", str(pcap_path),
        f"tcp port {port}",
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    await asyncio.sleep(0.35)
    try:
        args: list[object] = [
            "s_client", "-connect", f"{host}:{port}",
            "-tls1_3", "-groups", group, "-msg", "-no-interactive",
        ]
        if ca_file is not None:
            args.extend(["-CAfile", ca_file])
        t0 = time.perf_counter()
        out = await openssl.run(*args, timeout=30)
        wall_ms = (time.perf_counter() - t0) * 1000.0
        await asyncio.sleep(0.35)
    finally:
        tcpdump.send_signal(signal.SIGINT)
        await tcpdump.wait()

    hs = parse_s_client(out)
    if hs.group != group:
        raise RuntimeError(f"{label}: negotiated {hs.group}, expected {group}")
    if ca_file is not None:
        verify = parse_verify_code(out)
        if verify is None or verify[0] != 0:
            raise RuntimeError(f"{label}: verify failed: {verify}")
    stats = parse_pcap_tcp(pcap_path, port)
    return {
        "label": label,
        "signature": alg,
        "intermediates": intermediates,
        "ca_signature": ca_alg,
        "group": group,
        "tls_client_bytes": hs.bytes_written,
        "tls_server_bytes": hs.bytes_read,
        "client_hello_bytes": hs.sent.get("ClientHello", 0),
        "certificate_msg_bytes": hs.received.get("Certificate", 0),
        "certificate_verify_bytes": hs.received.get("CertificateVerify", 0),
        "wall_ms": round(wall_ms, 2),
        "pcap": asdict(stats),
    }


async def _cmd_local(args: argparse.Namespace) -> int:
    openssl = await find_openssl()
    netem_args = args.netem or ""
    if netem_args:
        _apply_netem("lo", netem_args)
    try:
        rows: list[dict[str, object]] = []
        with tempfile.TemporaryDirectory(prefix="pqtls-pcap-") as tmp:
            tmpdir = Path(tmp)
            pcap_dir = args.keep_pcaps or tmpdir
            pcap_dir.mkdir(parents=True, exist_ok=True)
            for idx, (label, alg, ints, ca_alg, group) in enumerate(CAPTURE_SCENARIOS):
                cred = await make_credential(
                    openssl, alg, tmpdir, intermediates=ints, ca_alg=ca_alg
                )
                port = 44500 + idx
                srv_args = [
                    str(openssl.path), "s_server", "-accept", f"127.0.0.1:{port}",
                    "-cert", str(cred.cert), "-key", str(cred.key),
                ]
                if cred.cert_chain is not None:
                    srv_args.extend(["-cert_chain", str(cred.cert_chain)])
                srv_args.extend(["-tls1_3", "-groups", group, "-www", "-quiet"])
                proc = await asyncio.create_subprocess_exec(
                    *srv_args,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                try:
                    await _wait_port("127.0.0.1", port)
                    slug = label.lower().replace(" ", "-").replace("·", "").replace("--", "-")
                    pcap_path = pcap_dir / f"{idx:02d}-{slug}.pcap"
                    row = await _run_client_scenario(
                        openssl, "127.0.0.1", port, label, alg, ints, ca_alg,
                        group, "lo", cred.ca_file, pcap_path,
                    )
                    rows.append(row)
                finally:
                    proc.kill()
                    await proc.wait()
        print(to_markdown(rows))
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "environment": {
                    "date_utc": datetime.now(UTC).isoformat(timespec="seconds"),
                    "openssl": openssl.version,
                    "mode": "loopback",
                    "mtu": _iface_mtu("lo"),
                    "netem_args": netem_args or None,
                    "iw10_segments": IW10_SEGMENTS,
                },
                "results": rows,
            }
            args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            print(f"Wrote {args.out}", file=sys.stderr)
    finally:
        if netem_args:
            _clear_netem("lo")
    return 0


async def _cmd_bridge_server(ctrl_port: int, tls_port: int, netem_args: str) -> int:
    openssl = await find_openssl()
    if netem_args:
        _apply_netem("eth0", netem_args)
    try:
        with tempfile.TemporaryDirectory(prefix="pqtls-srv-") as tmp:
            tmpdir = Path(tmp)
            async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                srv: asyncio.subprocess.Process | None = None
                try:
                    while line := await reader.readline():
                        req = json.loads(line.decode())
                        cmd = req["cmd"]
                        if srv is not None and srv.returncode is None:
                            srv.kill()
                            await srv.wait()
                            srv = None
                        if cmd == "stop":
                            writer.write(b'{"ok":true}\n')
                            await writer.drain()
                            return
                        cred = await make_credential(
                            openssl, req["alg"], tmpdir,
                            intermediates=req["intermediates"], ca_alg=req["ca_alg"],
                        )
                        srv_args = [
                            str(openssl.path), "s_server", "-accept", f"0.0.0.0:{tls_port}",
                            "-cert", str(cred.cert), "-key", str(cred.key),
                        ]
                        if cred.cert_chain is not None:
                            srv_args.extend(["-cert_chain", str(cred.cert_chain)])
                        srv_args.extend(["-tls1_3", "-groups", req["group"], "-www", "-quiet"])
                        srv = await asyncio.create_subprocess_exec(
                            *srv_args,
                            stdin=asyncio.subprocess.DEVNULL,
                            stdout=asyncio.subprocess.DEVNULL,
                            stderr=asyncio.subprocess.DEVNULL,
                        )
                        await _wait_port("127.0.0.1", tls_port)
                        ca_pem = cred.ca_file.read_text(encoding="utf-8") if cred.ca_file else None
                        resp = {"ok": True, "ca_pem": ca_pem}
                        writer.write((json.dumps(resp) + "\n").encode())
                        await writer.drain()
                finally:
                    if srv is not None and srv.returncode is None:
                        srv.kill()
                        await srv.wait()
                    writer.close()
                    await writer.wait_closed()

            done = asyncio.Event()
            async def wrapped(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
                await handle(r, w)
                done.set()

            server = await asyncio.start_server(wrapped, "0.0.0.0", ctrl_port)
            async with server:
                await done.wait()
    finally:
        if netem_args:
            _clear_netem("eth0")
    return 0


async def _cmd_bridge_client(
    host: str, ctrl_port: int, tls_port: int, netem_args: str, out_path: Path | None
) -> int:
    openssl = await find_openssl()
    if netem_args:
        _apply_netem("eth0", netem_args)
    try:
        await _wait_port(host, ctrl_port, timeout=20.0)
        reader, writer = await asyncio.open_connection(host, ctrl_port)
        rows: list[dict[str, object]] = []
        with tempfile.TemporaryDirectory(prefix="pqtls-cli-") as tmp:
            tmpdir = Path(tmp)
            for idx, (label, alg, ints, ca_alg, group) in enumerate(CAPTURE_SCENARIOS):
                req = {"cmd": "start", "alg": alg, "intermediates": ints,
                       "ca_alg": ca_alg, "group": group}
                writer.write((json.dumps(req) + "\n").encode())
                await writer.drain()
                resp = json.loads((await reader.readline()).decode())
                if not resp.get("ok"):
                    raise RuntimeError(f"server error for {label}: {resp}")
                ca_file: Path | None = None
                if resp.get("ca_pem"):
                    ca_file = tmpdir / f"root-{idx}.crt"
                    ca_file.write_text(resp["ca_pem"], encoding="utf-8")
                pcap_path = tmpdir / f"{idx:02d}.pcap"
                row = await _run_client_scenario(
                    openssl, host, tls_port, label, alg, ints, ca_alg,
                    group, "eth0", ca_file, pcap_path,
                )
                rows.append(row)
                print(
                    f"  {label:<42} S={row['pcap']['server_flight_wire_segs']:>2} segs  "  # type: ignore[index]
                    f"C={row['pcap']['client_first_flight_wire_segs']:>2} segs  "  # type: ignore[index]
                    f"{row['tls_server_bytes']:>6} B",
                    file=sys.stderr,
                )
            writer.write(b'{"cmd":"stop"}\n')
            await writer.drain()
            await reader.readline()
            writer.close()
            await writer.wait_closed()
        md = to_markdown(rows)
        print(md)
        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "environment": {
                    "date_utc": datetime.now(UTC).isoformat(timespec="seconds"),
                    "openssl": openssl.version,
                    "mode": "docker-bridge",
                    "interface": "eth0",
                    "mtu": _iface_mtu("eth0"),
                    "netem_args": netem_args or None,
                    "iw10_segments": IW10_SEGMENTS,
                },
                "results": rows,
            }
            out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            print(f"Wrote {out_path}", file=sys.stderr)
    finally:
        if netem_args:
            _clear_netem("eth0")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    sub = ap.add_subparsers(dest="mode", required=True)

    loc = sub.add_parser("local")
    loc.add_argument("--out", type=Path, default=None)
    loc.add_argument("--keep-pcaps", type=Path, default=None)
    loc.add_argument("--netem", default="")

    srv = sub.add_parser("server")
    srv.add_argument("--ctrl-port", type=int, default=4400)
    srv.add_argument("--port", type=int, default=int(os.environ.get("PORT", "4433")))
    srv.add_argument("--netem", default=os.environ.get("NETEM_ARGS", ""))

    cli = sub.add_parser("client")
    cli.add_argument("--host", default=os.environ.get("SERVER_HOST", "172.30.0.10"))
    cli.add_argument("--ctrl-port", type=int, default=4400)
    cli.add_argument("--port", type=int, default=int(os.environ.get("PORT", "4433")))
    cli.add_argument("--netem", default=os.environ.get("NETEM_ARGS", ""))
    cli.add_argument(
        "--out", type=Path, default=Path("results/linux-openssl-3.5.10-tcp-segments.json")
    )

    args = ap.parse_args()
    if args.mode == "local":
        return asyncio.run(_cmd_local(args))
    if args.mode == "server":
        return asyncio.run(_cmd_bridge_server(args.ctrl_port, args.port, args.netem))
    return asyncio.run(
        _cmd_bridge_client(args.host, args.ctrl_port, args.port, args.netem, args.out)
    )


if __name__ == "__main__":
    raise SystemExit(main())
