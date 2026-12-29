"""Measure TLS 1.3 handshake sizes across realistic certificate chains vs IW10 (14,600 B).

Usage:
    python -m pqtls.chains [--group X25519MLKEM768] [--out FILE]
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path

from .bench import environment
from .certs import make_credential
from .handshake import HandshakeResult, TLSServer, handshake
from .openssl import OpenSSL, find_openssl

# RFC 6928 initial congestion window (10 segments × 1,460 B Ethernet IPv4 MSS without timestamps).
IW10_BYTES = 14_600

# (label, leaf_alg, intermediates, ca_alg)
SCENARIOS: tuple[tuple[str, str, int, str | None], ...] = (
    ("ECDSA P-256 (leaf)", "ecdsa-p256", 0, None),
    ("ECDSA P-256 (+1 CA)", "ecdsa-p256", 1, "ecdsa-p256"),
    ("Ed25519 (leaf)", "ed25519", 0, None),
    ("Ed25519 (+1 CA)", "ed25519", 1, "ed25519"),
    ("RSA-2048 (leaf)", "rsa-2048", 0, None),
    ("RSA-2048 (+1 CA)", "rsa-2048", 1, "rsa-2048"),
    ("ML-DSA-44 (leaf)", "mldsa44", 0, None),
    ("ML-DSA-44 (+1 CA)", "mldsa44", 1, "mldsa44"),
    ("ML-DSA-65 (leaf)", "mldsa65", 0, None),
    ("ML-DSA-65 (+1 CA)", "mldsa65", 1, "mldsa65"),
    ("ML-DSA-65 (+2 CAs)", "mldsa65", 2, "mldsa65"),
    ("ECDSA leaf + ML-DSA-65 CA", "ecdsa-p256", 1, "mldsa65"),
    ("ML-DSA-65 leaf + ECDSA CA", "mldsa65", 1, "ecdsa-p256"),
    ("ML-DSA-87 (leaf)", "mldsa87", 0, None),
    ("ML-DSA-87 (+1 CA)", "mldsa87", 1, "mldsa87"),
)


async def run_chains(openssl: OpenSSL, group: str, workdir: Path) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    leaf_baseline: dict[str, int] = {}
    for label, alg, intermediates, ca_alg in SCENARIOS:
        cred = await make_credential(
            openssl, alg, workdir, intermediates=intermediates, ca_alg=ca_alg
        )
        async with TLSServer(openssl, cred, group) as server:
            hs: HandshakeResult = await handshake(openssl, server)
        if intermediates == 0:
            leaf_baseline[alg] = hs.bytes_read
        delta = hs.bytes_read - leaf_baseline.get(alg, hs.bytes_read)
        rows.append(
            {
                "label": label,
                "signature": alg,
                "group": group,
                "intermediates": intermediates,
                "ca_signature": cred.ca_alg,
                "cert_der_len": cred.cert_der_len,
                "chain_der_len": cred.chain_der_len,
                "delta_vs_leaf": delta,
                "exceeds_iw10": hs.bytes_read > IW10_BYTES,
                "handshake": asdict(hs),
            }
        )
        status = (
            f"EXCEEDS (+{hs.bytes_read - IW10_BYTES})"
            if hs.bytes_read > IW10_BYTES
            else "fits"
        )
        print(
            f"  {label:<28} {hs.bytes_read:>6} B  (Δ {delta:>+6} B)  IW10: {status}",
            file=sys.stderr,
        )
    return rows


def to_markdown(rows: list[dict[str, object]]) -> str:
    lines = [
        "| Chain scenario | Leaf DER | Chain DER | Certificate msg | CertificateVerify "
        "| Server sent | Δ vs leaf | IW10 (14,600 B) |",
        "|---|--:|--:|--:|--:|--:|--:|---|",
    ]
    for r in rows:
        hs = r["handshake"]
        assert isinstance(hs, dict)
        rec = hs["received"]
        assert isinstance(rec, dict)
        server_sent = int(hs["bytes_read"])
        delta = int(str(r["delta_vs_leaf"]))
        delta_s = "—" if int(str(r["intermediates"])) == 0 else f"{delta:+,}"
        iw10 = (
            f"Exceeds (+{server_sent - IW10_BYTES:,} B)"
            if server_sent > IW10_BYTES
            else "Fits"
        )
        lines.append(
            f"| {r['label']} | {int(str(r['cert_der_len'])):,} | {int(str(r['chain_der_len'])):,} "
            f"| {int(rec.get('Certificate', 0)):,} | {int(rec.get('CertificateVerify', 0)):,} "
            f"| {server_sent:,} | {delta_s} | {iw10} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    doc = (__doc__ or "").splitlines()[0]
    ap = argparse.ArgumentParser(prog="python -m pqtls.chains", description=doc)
    ap.add_argument("--group", default="X25519MLKEM768", help="TLS 1.3 key-exchange group")
    ap.add_argument("--out", type=Path, help="write JSON results here")
    args = ap.parse_args(argv)
    return asyncio.run(_main(args))


async def _main(args: argparse.Namespace) -> int:
    openssl = await find_openssl()
    print(f"Using {openssl.path} ({openssl.version}) · group={args.group}", file=sys.stderr)
    with tempfile.TemporaryDirectory(prefix="pqtls-chains-") as tmp:
        rows = await run_chains(openssl, args.group, Path(tmp))
    print(to_markdown(rows))
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        env = environment(openssl, seconds=0, runs=0, bytes_only=True)
        env["group"] = args.group
        env["iw10_bytes"] = IW10_BYTES
        payload = {"environment": env, "results": rows}
        args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
