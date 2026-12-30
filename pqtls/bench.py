"""Measure TLS 1.3 handshake size and throughput for each (signature, key-exchange group) pair.

Usage:
    python -m pqtls.bench [--groups G1,G2] [--sigs S1,S2] [--chain-depth {1,2,3}]
                          [--intermediates N] [--ca-sig ALG]
                          [--seconds N] [--runs N] [--warmup N] [--bytes-only] [--out FILE]
"""
from __future__ import annotations

import argparse
import asyncio
import json
import platform
import statistics
import sys
import tempfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from .certs import SIG_ALGS, make_credential
from .handshake import HandshakeResult, TLSServer, handshake
from .latency import Throughput, throughput
from .openssl import OpenSSL, find_openssl

DEFAULT_GROUPS = ("X25519", "secp256r1", "X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM768")
OPTIONAL_GROUPS = ("MLKEM1024", "SecP384r1MLKEM1024")
DEFAULT_SIGS = ("ecdsa-p256", "ed25519", "rsa-2048", "mldsa44", "mldsa65", "mldsa87")


@dataclass(frozen=True)
class Measurement:
    signature: str
    group: str
    cert_der_len: int
    handshake: HandshakeResult
    runs: list[Throughput]
    intermediates: int = 0
    ca_signature: str | None = None
    chain_der_len: int = 0

    def __post_init__(self) -> None:
        if self.chain_der_len == 0:
            object.__setattr__(self, "chain_der_len", self.cert_der_len)

    @property
    def median_per_second(self) -> float:
        return statistics.median(r.per_second for r in self.runs) if self.runs else 0.0

    @property
    def min_per_second(self) -> float:
        return min(r.per_second for r in self.runs) if self.runs else 0.0

    @property
    def max_per_second(self) -> float:
        return max(r.per_second for r in self.runs) if self.runs else 0.0

    @property
    def median_client_cpu_ms(self) -> float:
        return (
            statistics.median(r.client_cpu_ms_per_handshake for r in self.runs)
            if self.runs
            else 0.0
        )


async def measure(
    openssl: OpenSSL,
    sigs: list[str],
    groups: list[str],
    seconds: int,
    runs: int,
    workdir: Path,
    *,
    intermediates: int = 0,
    ca_sig: str | None = None,
    warmup: int = 0,
    bytes_only: bool = False,
) -> list[Measurement]:
    results: list[Measurement] = []
    for sig in sigs:
        cred = await make_credential(
            openssl, sig, workdir, intermediates=intermediates, ca_alg=ca_sig
        )
        for group in groups:
            # One combination at a time: concurrent servers would compete for the same CPU.
            async with TLSServer(openssl, cred, group) as server:
                hs = await handshake(openssl, server)
                if bytes_only:
                    tps: list[Throughput] = []
                else:
                    for _ in range(warmup):
                        await throughput(openssl, server, seconds, workdir)
                    tps = [await throughput(openssl, server, seconds, workdir) for _ in range(runs)]
            m = Measurement(
                sig,
                group,
                cred.cert_der_len,
                hs,
                tps,
                intermediates=cred.intermediates,
                ca_signature=cred.ca_alg,
                chain_der_len=cred.chain_der_len,
            )
            results.append(m)
            if bytes_only:
                print(
                    f"  {sig:<11} {group:<18} {hs.bytes_written:>6} B -> {hs.bytes_read:>6} B <-",
                    file=sys.stderr,
                )
            elif len(tps) >= 2:
                print(
                    f"  {sig:<11} {group:<18} {hs.bytes_written:>6} B -> {hs.bytes_read:>6} B <-"
                    f"  {m.median_per_second:8.1f} hs/s"
                    f" ({m.min_per_second:.1f}–{m.max_per_second:.1f})",
                    file=sys.stderr,
                )
            else:
                print(
                    f"  {sig:<11} {group:<18} {hs.bytes_written:>6} B -> {hs.bytes_read:>6} B <-"
                    f"  {m.median_per_second:8.1f} hs/s",
                    file=sys.stderr,
                )
    return results


def _chain_label(m: Measurement) -> str:
    if m.intermediates == 0:
        return "leaf"
    ca = m.ca_signature or m.signature
    return f"leaf + {m.intermediates}×{ca}"


def to_markdown(results: list[Measurement]) -> str:
    has_chains = any(m.intermediates > 0 for m in results)
    bytes_only = all(not m.runs for m in results)
    cols = ["Signature"]
    if has_chains:
        cols.append("Chain")
    cols.extend([
        "Group", "ClientHello", "ServerHello", "Certificate",
        "CertificateVerify", "Client sent", "Server sent",
    ])
    align = ["---"]
    if has_chains:
        align.append("---")
    align.extend(["---", "--:", "--:", "--:", "--:", "--:", "--:"])
    if not bytes_only:
        has_spread = any(len(m.runs) >= 2 for m in results)
        cols.append("Handshakes/s (median, min–max)" if has_spread else "Handshakes/s (median)")
        cols.append("Client CPU ms/hs (median)")
        align.extend(["--:", "--:"])

    lines = [
        "| " + " | ".join(cols) + " |",
        "|" + "|".join(align) + "|",
    ]
    for m in results:
        h = m.handshake
        row = [m.signature]
        if has_chains:
            row.append(_chain_label(m))
        row.extend([
            m.group,
            str(h.sent.get("ClientHello", 0)),
            str(h.received.get("ServerHello", 0)),
            str(h.received.get("Certificate", 0)),
            str(h.received.get("CertificateVerify", 0)),
            str(h.bytes_written),
            str(h.bytes_read),
        ])
        if not bytes_only:
            if len(m.runs) >= 2:
                hs_str = (
                    f"{m.median_per_second:.1f} "
                    f"({m.min_per_second:.1f}–{m.max_per_second:.1f})"
                )
            else:
                hs_str = f"{m.median_per_second:.1f}"
            row.append(hs_str)
            row.append(f"{m.median_client_cpu_ms:.3f}")
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines) + "\n"


def environment(
    openssl: OpenSSL,
    seconds: int,
    runs: int,
    *,
    warmup: int = 0,
    intermediates: int = 0,
    ca_sig: str | None = None,
    bytes_only: bool = False,
) -> dict[str, object]:
    return {
        "date_utc": datetime.now(UTC).isoformat(timespec="seconds"),
        "openssl": openssl.version,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "seconds_per_run": seconds,
        "runs": runs,
        "warmup_runs": warmup,
        "intermediates": intermediates,
        "ca_signature": ca_sig,
        "bytes_only": bytes_only,
    }


def _csv(value: str, allowed: tuple[str, ...] | None = None) -> list[str]:
    items = [v.strip() for v in value.split(",") if v.strip()]
    if allowed is not None:
        if bad := [v for v in items if v not in allowed]:
            raise argparse.ArgumentTypeError(f"unknown: {', '.join(bad)}")
    return items


def _positive(value: str) -> int:
    n = int(value)
    if n <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return n


def _non_negative(value: str) -> int:
    n = int(value)
    if n < 0:
        raise argparse.ArgumentTypeError("must be a non-negative integer")
    return n


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    doc = (__doc__ or "").splitlines()[0]
    ap = argparse.ArgumentParser(prog="python -m pqtls.bench", description=doc)
    ap.add_argument("--groups", type=_csv, default=list(DEFAULT_GROUPS))
    ap.add_argument("--sigs", type=lambda v: _csv(v, tuple(SIG_ALGS)), default=list(DEFAULT_SIGS))
    ap.add_argument(
        "--intermediates", type=int, choices=[0, 1, 2], default=None,
        help="intermediate CAs between offline root and leaf (0 = self-signed leaf)",
    )
    ap.add_argument(
        "--chain-depth", type=int, choices=[1, 2, 3], default=None,
        help=(
            "certificate chain depth: 1 = self-signed leaf, 2 = leaf + 1 intermediate CA, "
            "3 = leaf + 2 intermediate CAs (alias for --intermediates 0/1/2)"
        ),
    )
    ap.add_argument("--ca-sig", choices=tuple(SIG_ALGS), default=None,
                    help="signature algorithm for root/intermediate CAs (default: same as leaf)")
    ap.add_argument("--seconds", type=_positive, default=3, help="duration of each s_time run")
    ap.add_argument("--runs", type=_positive, default=3, help="s_time runs per combination")
    ap.add_argument("--warmup", type=_non_negative, default=0,
                    help="discarded s_time warmup runs per combination")
    ap.add_argument("--bytes-only", action="store_true",
                    help="measure handshake byte sizes only (skip s_time throughput)")
    ap.add_argument("--out", type=Path, help="write JSON results here")
    args = ap.parse_args(argv)
    if args.chain_depth is not None:
        depth_intermediates = args.chain_depth - 1
        if args.intermediates is not None and args.intermediates != depth_intermediates:
            ap.error("--chain-depth and --intermediates conflict; pass only one")
        args.intermediates = depth_intermediates
    elif args.intermediates is None:
        args.intermediates = 0
    args.chain_depth = args.intermediates + 1
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    return asyncio.run(_main(args))


async def _main(args: argparse.Namespace) -> int:
    openssl = await find_openssl()
    print(f"Using {openssl.path} ({openssl.version})", file=sys.stderr)
    with tempfile.TemporaryDirectory(prefix="pqtls-") as tmp:
        results = await measure(
            openssl,
            args.sigs,
            args.groups,
            args.seconds,
            args.runs,
            Path(tmp),
            intermediates=args.intermediates,
            ca_sig=args.ca_sig,
            warmup=args.warmup,
            bytes_only=args.bytes_only,
        )
    print(to_markdown(results))
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "environment": environment(
                openssl,
                args.seconds,
                args.runs,
                warmup=args.warmup,
                intermediates=args.intermediates,
                ca_sig=args.ca_sig,
                bytes_only=args.bytes_only,
            ),
            "results": [
                {
                    **asdict(m),
                    "median_per_second": m.median_per_second,
                    "min_per_second": m.min_per_second,
                    "max_per_second": m.max_per_second,
                    "median_client_cpu_ms": m.median_client_cpu_ms,
                }
                for m in results
            ],
        }
        args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
