"""Measure Shannon entropy and RFC 8879 certificate compression on classical vs ML-DSA chains.

Tests whether zlib (RFC 8879 algorithm 1) or LZMA can pull ML-DSA-65 (+1 CA) back under IW10.

Usage:
    python3 scripts/cert_compression_check.py [--out results/linux-openssl-3.5.10-compression.json]
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import lzma
import math
import re
import sys
import tempfile
import zlib
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pqtls.bench import environment  # noqa: E402
from pqtls.certs import make_credential  # noqa: E402
from pqtls.chains import IW10_BYTES  # noqa: E402
from pqtls.handshake import TLSServer, handshake  # noqa: E402
from pqtls.openssl import OpenSSL, find_openssl  # noqa: E402

_PEM_BLOCK_RE = re.compile(r"-----BEGIN [^-]+-----(.*?)-----END [^-]+-----", re.S)

SCENARIOS: tuple[tuple[str, str, int], ...] = (
    ("ECDSA P-256 (leaf)", "ecdsa-p256", 0),
    ("ECDSA P-256 (+1 CA)", "ecdsa-p256", 1),
    ("Ed25519 (leaf)", "ed25519", 0),
    ("Ed25519 (+1 CA)", "ed25519", 1),
    ("RSA-2048 (leaf)", "rsa-2048", 0),
    ("RSA-2048 (+1 CA)", "rsa-2048", 1),
    ("ML-DSA-44 (leaf)", "mldsa44", 0),
    ("ML-DSA-44 (+1 CA)", "mldsa44", 1),
    ("ML-DSA-65 (leaf)", "mldsa65", 0),
    ("ML-DSA-65 (+1 CA)", "mldsa65", 1),
    ("ML-DSA-65 (+2 CAs)", "mldsa65", 2),
    ("ML-DSA-87 (leaf)", "mldsa87", 0),
    ("ML-DSA-87 (+1 CA)", "mldsa87", 1),
)


def shannon_entropy(data: bytes) -> float:
    """Return Shannon entropy in bits per byte (max 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def pem_to_wire_der(pem: str) -> bytes:
    """Concatenate decoded DER bytes from all PEM blocks (mirrors TLS Certificate payload)."""
    blocks = [
        base64.b64decode("".join(m.group(1).split()))
        for m in _PEM_BLOCK_RE.finditer(pem)
    ]
    if not blocks:
        raise ValueError("no PEM blocks found")
    return b"".join(blocks)


def to_markdown(rows: list[dict[str, Any]]) -> str:
    lines = [
        "| Chain scenario | DER bytes | Entropy (bits/B) | zlib-9 (B) | zlib savings "
        "| LZMA (B) | LZMA savings | Est. flight w/ zlib | IW10 (14,600 B) |",
        "|---|--:|--:|--:|--:|--:|--:|--:|---|",
    ]
    for r in rows:
        iw10 = (
            f"Exceeds (+{r['est_server_flight_zlib_b'] - IW10_BYTES:,} B)"
            if r["still_exceeds_iw10_zlib"]
            else "Fits"
        )
        lines.append(
            f"| {r['label']} | {r['chain_der_bytes']:,} | {r['shannon_entropy_bits']:.3f} "
            f"| {r['zlib_bytes']:,} | {r['zlib_savings_pct']:.1f}% "
            f"| {r['lzma_bytes']:,} | {r['lzma_savings_pct']:.1f}% "
            f"| {r['est_server_flight_zlib_b']:,} | {iw10} |"
        )
    return "\n".join(lines) + "\n"


async def run_all(openssl: OpenSSL, group: str, workdir: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for label, alg, intermediates in SCENARIOS:
        cred = await make_credential(
            openssl,
            alg,
            workdir,
            intermediates=intermediates,
            ca_alg=alg if intermediates else None,
        )
        pem = cred.cert.read_text(encoding="utf-8")
        if cred.cert_chain is not None:
            pem += cred.cert_chain.read_text(encoding="utf-8")
        wire_der = pem_to_wire_der(pem)

        async with TLSServer(openssl, cred, group) as server:
            hs = await handshake(openssl, server)

        ent = round(shannon_entropy(wire_der), 4)
        zlib_b = len(zlib.compress(wire_der, level=9))
        lzma_b = len(lzma.compress(wire_der, preset=9))
        zlib_sav = round(100.0 * (1.0 - zlib_b / len(wire_der)), 2)
        lzma_sav = round(100.0 * (1.0 - lzma_b / len(wire_der)), 2)
        # RFC 8879 adds 2 B algorithm + 3 B uncompressed-length inside CompressedCertificate.
        cert_msg_raw = int(hs.received.get("Certificate", 0))
        est_flight_zlib = hs.bytes_read - cert_msg_raw + (4 + 2 + 3 + zlib_b)
        still_exceeds = est_flight_zlib > IW10_BYTES

        rows.append(
            {
                "label": label,
                "signature": alg,
                "intermediates": intermediates,
                "group": group,
                "chain_der_bytes": len(wire_der),
                "server_flight_raw_b": hs.bytes_read,
                "shannon_entropy_bits": ent,
                "zlib_bytes": zlib_b,
                "zlib_savings_pct": zlib_sav,
                "lzma_bytes": lzma_b,
                "lzma_savings_pct": lzma_sav,
                "est_server_flight_zlib_b": est_flight_zlib,
                "still_exceeds_iw10_zlib": still_exceeds,
            }
        )
        print(
            f"  {label:<22} DER={len(wire_der):>6} B  H={ent:.3f} b/B  "
            f"zlib={zlib_b:>6} B ({zlib_sav:>5.1f}%)  lzma={lzma_b:>6} B ({lzma_sav:>5.1f}%)",
            file=sys.stderr,
        )
    return rows


async def _main(args: argparse.Namespace) -> int:
    openssl = await find_openssl()
    print(f"Using {openssl.path} ({openssl.version}) · group={args.group}", file=sys.stderr)
    with tempfile.TemporaryDirectory(prefix="pqtls-comp-") as tmp:
        rows = await run_all(openssl, args.group, Path(tmp))
    md = to_markdown(rows)
    print(md)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        env = environment(openssl, seconds=0, runs=0, bytes_only=True)
        env["group"] = args.group
        env["iw10_bytes"] = IW10_BYTES
        env["rfc8879_note"] = (
            "CompressedCertificate estimate = raw_flight - Certificate_msg "
            "+ (4 + 2 + 3 + len(zlib-9))."
        )
        args.out.write_text(
            json.dumps({"environment": env, "results": rows}, indent=2) + "\n", encoding="utf-8"
        )
        md_path = args.out.with_suffix(".md")
        md_path.write_text(md, encoding="utf-8")
        print(f"Wrote {args.out} and {md_path}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    doc = (__doc__ or "").splitlines()[0]
    ap = argparse.ArgumentParser(description=doc)
    ap.add_argument("--group", default="X25519MLKEM768", help="TLS 1.3 key-exchange group")
    ap.add_argument("--out", type=Path, help="output JSON path (also writes sibling .md)")
    return asyncio.run(_main(ap.parse_args(argv)))


if __name__ == "__main__":
    raise SystemExit(main())
