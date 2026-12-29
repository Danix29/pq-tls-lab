"""Export pq-tls-lab JSON result files to RFC 4180 CSV.

Supports matrix, chains, wan, rustls-comparison, and certificate-compression JSON schemas.

Usage:
    python3 -m pqtls.export results/linux-openssl-3.5.10.json --out matrix.csv
"""
from __future__ import annotations

import argparse
import csv
import io
import json
from pathlib import Path
from typing import Any


def detect_schema(data: dict[str, Any]) -> str:
    rows = data.get("results")
    if not isinstance(rows, list) or not rows:
        raise ValueError("JSON results list is empty or missing")
    first = rows[0]
    if "profiles" in first:
        return "wan"
    if "rustls" in first and "openssl" in first:
        return "rustls"
    if "shannon_entropy_bits" in first:
        return "compression"
    if "exceeds_iw10" in first:
        return "chains"
    if "handshake" in first:
        return "matrix"
    raise ValueError(f"unrecognized results schema keys: {sorted(first)}")


def rows_to_csv(data: dict[str, Any]) -> str:
    schema = detect_schema(data)
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    rows: list[dict[str, Any]] = data["results"]

    if schema == "matrix":
        writer.writerow([
            "signature", "group", "intermediates", "ca_signature",
            "cert_der_len", "chain_der_len",
            "client_hello_b", "server_hello_b", "certificate_b", "certificate_verify_b",
            "client_sent_b", "server_sent_b",
            "median_hs_per_s", "min_hs_per_s", "max_hs_per_s", "median_client_cpu_ms",
        ])
        for r in rows:
            hs = r["handshake"]
            sent, rec = hs["sent"], hs["received"]
            writer.writerow([
                r["signature"], r["group"], r.get("intermediates", 0), r.get("ca_signature") or "",
                r.get("cert_der_len", ""), r.get("chain_der_len", r.get("cert_der_len", "")),
                sent.get("ClientHello", 0), rec.get("ServerHello", 0),
                rec.get("Certificate", 0), rec.get("CertificateVerify", 0),
                hs["bytes_written"], hs["bytes_read"],
                r.get("median_per_second", ""), r.get("min_per_second", ""),
                r.get("max_per_second", ""), r.get("median_client_cpu_ms", ""),
            ])
    elif schema == "chains":
        writer.writerow([
            "label", "signature", "ca_signature", "intermediates", "group",
            "cert_der_len", "chain_der_len", "certificate_msg_b", "certificate_verify_b",
            "server_sent_b", "delta_vs_leaf_b", "exceeds_iw10",
        ])
        for r in rows:
            hs = r["handshake"]
            rec = hs["received"]
            writer.writerow([
                r["label"], r["signature"], r.get("ca_signature") or "", r["intermediates"],
                r["group"], r["cert_der_len"], r["chain_der_len"],
                rec.get("Certificate", 0), rec.get("CertificateVerify", 0),
                hs["bytes_read"], r["delta_vs_leaf"], r["exceeds_iw10"],
            ])
    elif schema == "wan":
        writer.writerow([
            "label", "signature", "intermediates", "group", "profile",
            "p50_ms", "p90_ms", "min_ms", "max_ms",
            "median_server_segs", "median_server_bursts", "trials_with_drop", "total_drops",
        ])
        for r in rows:
            for pname, p in r["profiles"].items():
                writer.writerow([
                    r["label"], r["signature"], r["intermediates"], r["group"], pname,
                    p["p50_ms"], p["p90_ms"], p["min_ms"], p["max_ms"],
                    p["median_server_segs"], p["median_server_bursts"],
                    p["trials_with_drop"], p["total_drops"],
                ])
    elif schema == "rustls":
        writer.writerow([
            "signature", "group", "openssl_ch_b", "rustls_ch_b",
            "openssl_median_hs_s", "openssl_min_hs_s", "openssl_max_hs_s",
            "rustls_median_hs_s", "rustls_min_hs_s", "rustls_max_hs_s",
            "ratio_rustls_over_openssl",
        ])
        for r in rows:
            o, ru = r["openssl"], r["rustls"]
            ratio = (
                round(ru["median_per_second"] / o["median_per_second"], 4)
                if o["median_per_second"]
                else ""
            )
            writer.writerow([
                r["signature"], r["group"],
                o["client_hello_msg_bytes"], ru["client_hello_msg_bytes"],
                o["median_per_second"], o["min_per_second"], o["max_per_second"],
                ru["median_per_second"], ru["min_per_second"], ru["max_per_second"],
                ratio,
            ])
    elif schema == "compression":
        writer.writerow([
            "label", "signature", "intermediates", "chain_der_bytes",
            "shannon_entropy_bits", "zlib_bytes", "zlib_savings_pct",
            "lzma_bytes", "lzma_savings_pct", "est_server_flight_zlib_b",
            "still_exceeds_iw10_zlib",
        ])
        for r in rows:
            writer.writerow([
                r["label"], r["signature"], r["intermediates"], r["chain_der_bytes"],
                r["shannon_entropy_bits"], r["zlib_bytes"], r["zlib_savings_pct"],
                r["lzma_bytes"], r["lzma_savings_pct"], r["est_server_flight_zlib_b"],
                r["still_exceeds_iw10_zlib"],
            ])
    return buf.getvalue()


def main(argv: list[str] | None = None) -> int:
    doc = (__doc__ or "").splitlines()[0]
    ap = argparse.ArgumentParser(prog="python3 -m pqtls.export", description=doc)
    ap.add_argument("src", type=Path, help="input results JSON file")
    ap.add_argument("--out", type=Path, help="optional output CSV path (stdout if omitted)")
    args = ap.parse_args(argv)
    text = rows_to_csv(json.loads(args.src.read_text(encoding="utf-8")))
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8", newline="")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
