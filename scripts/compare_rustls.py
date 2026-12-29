"""Compare OpenSSL 3.5.10 and rustls 0.23 (aws-lc-rs) against the same OpenSSL s_server."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pqtls.latency import client_conf, parse_s_time  # noqa: E402

HOST = "127.0.0.1"
DEFAULT_IMAGE = "pq-tls-lab"
DEFAULT_RUST_BIN = ROOT / "rust" / "target" / "release" / "pqtls-rustls-client"

# Mutually supported signature algorithms (rustls 0.23 does not yet verify ML-DSA certs)
# and key-exchange groups shared by OpenSSL 3.5.10 and rustls 0.23 + aws-lc-rs.
SIG_ALGS: tuple[str, ...] = ("ecdsa-p256", "ed25519")
GROUPS: tuple[str, ...] = (
    "X25519",
    "secp256r1",
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
)

_ALG_REQ: dict[str, list[str]] = {
    "ecdsa-p256": ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
    "ed25519": ["-newkey", "ed25519"],
}

_MSG_RE = re.compile(r"^(>>>|<<<) TLS [\d.]+, Handshake \[length ([0-9a-f]+)\], (\w+)", re.M)
_GROUP_RE = re.compile(r"^Negotiated TLS1\.3 group: (\S+)", re.M)
_TEMP_KEY_RE = re.compile(r"^Peer Temp Key: (?:ECDH, )?([^,\s]+),", re.M)
_VERIFY_RE = re.compile(r"^Verify return code: (\d+) \(([^)]+)\)", re.M)
_CURVE_TO_GROUP = {
    "prime256v1": "secp256r1",
    "secp384r1": "secp384r1",
    "secp521r1": "secp521r1",
}


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, 0))
        return int(s.getsockname()[1])


def _docker_run(image: str, workdir: Path, entry: str, args: list[str]) -> str:
    cmd = [
        "docker", "run", "--rm", "--network", "host",
        "-v", f"{workdir}:/work",
        "--entrypoint", entry,
        image, *args,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc.stdout + proc.stderr


def _make_san_chain(image: str, alg: str, workdir: Path) -> tuple[Path, Path, Path]:
    """Create a Root CA -> Leaf chain with SAN=DNS:localhost,IP:127.0.0.1 for rustls-webpki."""
    cdir = workdir / alg
    cdir.mkdir(parents=True, exist_ok=True)
    req_args = _ALG_REQ[alg]

    _docker_run(image, workdir, "openssl", [
        "req", "-x509", *req_args,
        "-keyout", f"/work/{alg}/root.key",
        "-out", f"/work/{alg}/root.crt",
        "-nodes", "-subj", "/CN=pqtls Compare Root CA", "-days", "1",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    ])
    _docker_run(image, workdir, "openssl", [
        "req", "-new", *req_args,
        "-keyout", f"/work/{alg}/leaf.key",
        "-out", f"/work/{alg}/leaf.csr",
        "-nodes", "-subj", "/CN=localhost",
    ])
    ext_file = cdir / "leaf.ext"
    ext_file.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        encoding="utf-8",
    )
    _docker_run(image, workdir, "openssl", [
        "x509", "-req",
        "-in", f"/work/{alg}/leaf.csr",
        "-CA", f"/work/{alg}/root.crt",
        "-CAkey", f"/work/{alg}/root.key",
        "-CAcreateserial",
        "-out", f"/work/{alg}/leaf.crt",
        "-days", "1",
        "-extfile", f"/work/{alg}/leaf.ext",
    ])
    # Ensure files created by container root are readable by host rustls binary.
    for p in cdir.iterdir():
        try:
            os.chmod(p, 0o644)
        except PermissionError:
            pass
    return cdir / "leaf.crt", cdir / "leaf.key", cdir / "root.crt"


def _wait_port(port: int, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((HOST, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"s_server on {HOST}:{port} not listening within {timeout}s")


def _probe_openssl_client(
    image: str, workdir: Path, alg: str, group: str, port: int
) -> tuple[int, str]:
    proc = subprocess.run(
        [
            "docker", "run", "--rm", "-i", "--network", "host",
            "-v", f"{workdir}:/work:ro",
            "--entrypoint", "openssl",
            image, "s_client",
            "-connect", f"{HOST}:{port}",
            "-CAfile", f"/work/{alg}/root.crt",
            "-tls1_3", "-groups", group,
            "-msg", "-verify_return_error",
        ],
        input="",
        capture_output=True,
        text=True,
        timeout=30,
    )
    out = proc.stdout + proc.stderr
    if proc.returncode != 0:
        raise RuntimeError(f"openssl s_client failed for {alg}/{group}:\n{out[-1200:]}")
    vm = _VERIFY_RE.search(out)
    if not vm or int(vm.group(1)) != 0:
        raise RuntimeError(f"openssl verification failed for {alg}/{group}:\n{out[-800:]}")
    gm = _GROUP_RE.search(out)
    if gm:
        neg = gm.group(1)
    else:
        tm = _TEMP_KEY_RE.search(out)
        if not tm:
            raise RuntimeError(f"missing negotiated group in s_client output:\n{out[-800:]}")
        neg = _CURVE_TO_GROUP.get(tm.group(1), tm.group(1))
    if neg != group:
        raise RuntimeError(f"openssl negotiated {neg}, expected {group}")
    ch_bytes = 0
    for direction, length, name in _MSG_RE.findall(out):
        if direction == ">>>" and name == "ClientHello":
            ch_bytes = int(length, 16)
            break
    if ch_bytes == 0:
        raise RuntimeError(f"missing ClientHello in s_client -msg output:\n{out[-800:]}")
    return ch_bytes, neg


def _bench_openssl_client(
    image: str, workdir: Path, alg: str, group: str, port: int,
    seconds: int, runs: int, warmup: int,
) -> dict[str, object]:
    cnf = workdir / f"client-{group}.cnf"
    cnf.write_text(client_conf(group), encoding="utf-8")
    os.chmod(cnf, 0o644)

    helper = (
        "import json, subprocess, sys, time\n"
        "cmd = sys.argv[1:]\n"
        "t0 = time.monotonic()\n"
        "p = subprocess.run(cmd, capture_output=True, text=True)\n"
        "wall = time.monotonic() - t0\n"
        "print(json.dumps({'rc': p.returncode, 'wall': wall, 'out': p.stdout + p.stderr}))\n"
    )

    def one_run() -> tuple[int, float]:
        cmd = [
            "docker", "run", "--rm", "--network", "host",
            "-v", f"{workdir}:/work:ro",
            "-e", f"OPENSSL_CONF=/work/client-{group}.cnf",
            "--entrypoint", "python3",
            image, "-c", helper,
            "openssl", "s_time",
            "-connect", f"{HOST}:{port}",
            "-new", "-time", str(seconds),
            "-CAfile", f"/work/{alg}/root.crt",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=seconds + 60)
        if proc.returncode != 0:
            raise RuntimeError(
                f"s_time container failed for {alg}/{group}:\n"
                f"{(proc.stdout + proc.stderr)[-1200:]}"
            )
        payload = json.loads(proc.stdout)
        if payload["rc"] != 0:
            raise RuntimeError(
                f"s_time failed for {alg}/{group}:\n{payload['out'][-1200:]}"
            )
        conns, _user_s = parse_s_time(payload["out"])
        return conns, float(payload["wall"])

    for _ in range(warmup):
        one_run()
    run_rows = []
    rates = []
    for _ in range(runs):
        conns, wall = one_run()
        run_rows.append({"connections": conns, "wall_seconds": round(wall, 4)})
        rates.append(conns / wall)
    return {
        "runs": run_rows,
        "median_per_second": round(statistics.median(rates), 2),
        "min_per_second": round(min(rates), 2),
        "max_per_second": round(max(rates), 2),
    }


def _bench_rustls_client(
    rust_bin: Path, ca_file: Path, group: str, port: int,
    seconds: int, runs: int, warmup: int,
) -> dict[str, object]:
    proc = subprocess.run(
        [
            str(rust_bin),
            "--connect", f"{HOST}:{port}",
            "--ca-file", str(ca_file),
            "--group", group,
            "--seconds", str(seconds),
            "--runs", str(runs),
            "--warmup", str(warmup),
        ],
        capture_output=True,
        text=True,
        timeout=seconds * (runs + warmup) + 60,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"rustls client failed for {group}:\n{proc.stdout}\n{proc.stderr}"
        )
    return json.loads(proc.stdout)  # type: ignore[no-any-return]


def to_markdown(data: dict[str, object]) -> str:
    rows = data["results"]
    assert isinstance(rows, list)
    lines = [
        "| Signature | Group | OpenSSL CH (B) | rustls CH (B) | OpenSSL hs/s (min–max) "
        "| rustls hs/s (min–max) | Ratio (rustls/OpenSSL) |",
        "|---|---|--:|--:|--:|--:|--:|",
    ]
    for r in rows:
        ossl = r["openssl"]
        rls = r["rustls"]
        o_med = ossl["median_per_second"]
        r_med = rls["median_per_second"]
        ratio = r_med / o_med if o_med else 0.0
        lines.append(
            f"| {r['signature']} | {r['group']} "
            f"| {ossl['client_hello_msg_bytes']:,} | {rls['client_hello_msg_bytes']:,} "
            f"| {o_med:.1f} ({ossl['min_per_second']:.1f}–{ossl['max_per_second']:.1f}) "
            f"| {r_med:.1f} ({rls['min_per_second']:.1f}–{rls['max_per_second']:.1f}) "
            f"| {ratio:.2f}× |"
        )
    return "\n".join(lines) + "\n"


def _rustls_crate_version() -> str:
    lock = ROOT / "rust" / "Cargo.lock"
    if not lock.exists():
        return "0.23"
    m = re.search(r'name = "rustls"\nversion = "([^"]+)"', lock.read_text(encoding="utf-8"))
    return m.group(1) if m else "0.23"


def _aws_lc_rs_version() -> str:
    lock = ROOT / "rust" / "Cargo.lock"
    if not lock.exists():
        return "unknown"
    m = re.search(r'name = "aws-lc-rs"\nversion = "([^"]+)"', lock.read_text(encoding="utf-8"))
    return m.group(1) if m else "unknown"


def _openssl_version(image: str) -> str:
    proc = subprocess.run(
        ["docker", "run", "--rm", "--entrypoint", "openssl", image, "version"],
        capture_output=True, text=True, check=True, timeout=30,
    )
    return proc.stdout.strip()


def run_suite(
    image: str, rust_bin: Path, seconds: int, runs: int, warmup: int
) -> dict[str, object]:
    ossl_ver = _openssl_version(image)
    rustls_ver = _rustls_crate_version()
    awslc_ver = _aws_lc_rs_version()
    results: list[dict[str, object]] = []

    with tempfile.TemporaryDirectory(prefix="pqtls-rustls-") as td:
        workdir = Path(td)
        os.chmod(workdir, 0o755)
        for alg in SIG_ALGS:
            _leaf, _key, root_ca = _make_san_chain(image, alg, workdir)
            for group in GROUPS:
                port = _free_port()
                cname = f"pqtls-cmp-srv-{port}"
                srv = subprocess.Popen(
                    [
                        "docker", "run", "--rm", "--name", cname, "--network", "host",
                        "-v", f"{workdir}:/work:ro",
                        "--entrypoint", "openssl",
                        image, "s_server",
                        "-accept", f"{HOST}:{port}",
                        "-cert", f"/work/{alg}/leaf.crt",
                        "-key", f"/work/{alg}/leaf.key",
                        "-tls1_3", "-groups", group, "-www", "-quiet",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    _wait_port(port)
                    ossl_ch, _neg = _probe_openssl_client(image, workdir, alg, group, port)
                    ossl_tp = _bench_openssl_client(
                        image, workdir, alg, group, port, seconds, runs, warmup
                    )
                    rls = _bench_rustls_client(
                        rust_bin, root_ca, group, port, seconds, runs, warmup
                    )
                    print(
                        f"{alg:10s}  {group:18s}  "
                        f"CH ossl={ossl_ch:4d} rls={rls['client_hello_msg_bytes']:4d}  "
                        f"ossl={ossl_tp['median_per_second']:6.1f}  "
                        f"rls={rls['median_per_second']:6.1f} hs/s",
                        flush=True,
                    )
                    results.append({
                        "signature": alg,
                        "group": group,
                        "openssl": {
                            "client_hello_msg_bytes": ossl_ch,
                            **ossl_tp,
                        },
                        "rustls": {
                            "client_hello_record_bytes": rls["client_hello_record_bytes"],
                            "client_hello_msg_bytes": rls["client_hello_msg_bytes"],
                            "bytes_written": rls["bytes_written"],
                            "bytes_read": rls["bytes_read"],
                            "runs": rls["runs"],
                            "median_per_second": rls["median_per_second"],
                            "min_per_second": rls["min_per_second"],
                            "max_per_second": rls["max_per_second"],
                        },
                    })
                finally:
                    subprocess.run(["docker", "stop", "-t", "2", cname], capture_output=True)
                    try:
                        srv.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        srv.kill()

    return {
        "environment": {
            "date_utc": datetime.now(UTC).isoformat(),
            "server": f"{ossl_ver} s_server (Docker --network host)",
            "openssl_client": f"{ossl_ver} s_time -new (Docker --network host)",
            "rustls_client": f"rustls {rustls_ver} + aws-lc-rs {awslc_ver} (host release binary)",
            "seconds_per_run": seconds,
            "runs": runs,
            "warmup": warmup,
            "note": (
                "Both clients verify the same Root CA -> Leaf chain (SAN localhost/127.0.0.1) "
                "against the same OpenSSL s_server instance. ClientHello byte counts include the "
                "4-byte TLS handshake header and exclude the 5-byte TLS record header. OpenSSL "
                "s_time wall_seconds is measured inside the container so docker startup overhead "
                "is excluded; only client process startup (~a few ms over a multi-second run) "
                "remains."
            ),
        },
        "results": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default=DEFAULT_IMAGE)
    parser.add_argument("--rust-bin", type=Path, default=DEFAULT_RUST_BIN)
    parser.add_argument("--seconds", type=int, default=2)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--out", type=Path, default=ROOT / "results" / "linux-openssl-vs-rustls")
    args = parser.parse_args()

    if not shutil.which("docker"):
        print("docker not found", file=sys.stderr)
        return 1
    if not args.rust_bin.exists():
        print(f"rustls binary not found: {args.rust_bin}", file=sys.stderr)
        return 1

    data = run_suite(args.image, args.rust_bin, args.seconds, args.runs, args.warmup)
    out_json = args.out.with_suffix(".json")
    out_md = args.out.with_suffix(".md")
    out_json.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    out_md.write_text(to_markdown(data), encoding="utf-8")
    print(f"Wrote {out_json} and {out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
