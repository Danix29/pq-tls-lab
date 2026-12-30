"""Generate self-signed or CA-chained server credentials for each signature algorithm under test."""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from pathlib import Path

from .openssl import OpenSSL

# Arguments for `openssl req -x509` / `-new`. ML-DSA parameter sets are FIPS 204;
# the classical ones are the usual baselines for a TLS server certificate.
# SLH-DSA is omitted because OpenSSL 3.5's TLS 1.3 server rejects SLH-DSA certificates
# (`ssl_set_cert:unknown certificate type`).
SIG_ALGS: dict[str, tuple[str, ...]] = {
    "ecdsa-p256": ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"),
    "ed25519": ("-newkey", "ed25519"),
    "rsa-2048": ("-newkey", "rsa:2048"),
    "mldsa44": ("-newkey", "mldsa44"),
    "mldsa65": ("-newkey", "mldsa65"),
    "mldsa87": ("-newkey", "mldsa87"),
}

# OpenSSL 3.5 generates X.509 SLH-DSA certificates via `openssl req`, though `s_server`
# rejects them in TLS 1.3 (`ssl_set_cert:unknown certificate type`). Kept separate so
# FIPS 205 certificate DER sizes can still be measured reproducibly without breaking TLS runs.
SLH_DSA_CERT_ONLY_ALGS: dict[str, tuple[str, ...]] = {
    "slh-dsa-sha2-128s": ("-newkey", "slh-dsa-sha2-128s"),
    "slh-dsa-sha2-128f": ("-newkey", "slh-dsa-sha2-128f"),
}

_PEM_BLOCK_RE = re.compile(r"-----BEGIN [^-]+-----(.*?)-----END [^-]+-----", re.S)


@dataclass(frozen=True)
class Credential:
    alg: str
    cert: Path
    key: Path
    cert_der_len: int
    intermediates: int = 0
    ca_alg: str | None = None
    cert_chain: Path | None = None  # Intermediate PEMs sent via `s_server -cert_chain`
    ca_file: Path | None = None  # Offline Root CA PEM for `s_client -CAfile`
    chain_der_len: int = 0  # Total DER bytes sent on the wire (leaf + intermediates)

    def __post_init__(self) -> None:
        if self.chain_der_len == 0:
            object.__setattr__(self, "chain_der_len", self.cert_der_len)


def pem_chain_der_lens(pem: str) -> list[int]:
    """Lengths in bytes of the DER encodings inside every PEM block."""
    lens = [len(base64.b64decode("".join(m.group(1).split()))) for m in _PEM_BLOCK_RE.finditer(pem)]
    if not lens:
        raise ValueError("no PEM block found")
    return lens


def pem_der_len(pem: str) -> int:
    """Length in bytes of the DER encoding inside the first PEM block."""
    return pem_chain_der_lens(pem)[0]


async def make_credential(
    openssl: OpenSSL,
    alg: str,
    workdir: Path,
    *,
    intermediates: int = 0,
    ca_alg: str | None = None,
) -> Credential:
    """Create a leaf credential in `workdir`, optionally signed through 1 or 2 intermediate CAs."""
    if alg not in SIG_ALGS:
        raise ValueError(f"unknown signature algorithm {alg!r}; choose from {sorted(SIG_ALGS)}")
    if intermediates not in (0, 1, 2):
        raise ValueError(f"intermediates must be 0, 1, or 2; got {intermediates}")
    if ca_alg is not None and ca_alg not in SIG_ALGS:
        raise ValueError(
            f"unknown CA signature algorithm {ca_alg!r}; choose from {sorted(SIG_ALGS)}"
        )

    if intermediates == 0:
        cert, key = workdir / f"{alg}.crt", workdir / f"{alg}.key"
        await openssl.run(
            "req", "-x509", *SIG_ALGS[alg],
            "-keyout", key, "-out", cert, "-nodes",
            "-subj", "/CN=localhost", "-days", "1",
        )
        return Credential(alg, cert, key, pem_der_len(cert.read_text(encoding="utf-8")))

    issuer_alg = ca_alg or alg
    cdir = workdir / f"{alg}-i{intermediates}-{issuer_alg}"
    cdir.mkdir(parents=True, exist_ok=True)

    root_key, root_crt = cdir / "root.key", cdir / "root.crt"
    await openssl.run(
        "req", "-x509", *SIG_ALGS[issuer_alg],
        "-keyout", root_key, "-out", root_crt, "-nodes",
        "-subj", "/CN=pqtls Root CA", "-days", "1",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    )

    parent_crt, parent_key = root_crt, root_key
    int_certs: list[Path] = []
    for i in range(1, intermediates + 1):
        int_key = cdir / f"int{i}.key"
        int_csr = cdir / f"int{i}.csr"
        int_crt = cdir / f"int{i}.crt"
        int_ext = cdir / f"int{i}.ext"
        int_ext.write_text(
            f"basicConstraints=critical,CA:TRUE,pathlen:{intermediates - i}\n"
            "keyUsage=critical,keyCertSign,cRLSign\n",
            encoding="utf-8",
        )
        await openssl.run(
            "req", "-new", *SIG_ALGS[issuer_alg],
            "-keyout", int_key, "-out", int_csr, "-nodes",
            "-subj", f"/CN=pqtls Intermediate CA {i}",
        )
        await openssl.run(
            "x509", "-req", "-in", int_csr,
            "-CA", parent_crt, "-CAkey", parent_key, "-CAcreateserial",
            "-out", int_crt, "-days", "1", "-extfile", int_ext,
        )
        parent_crt, parent_key = int_crt, int_key
        int_certs.append(int_crt)

    leaf_key = cdir / "leaf.key"
    leaf_csr = cdir / "leaf.csr"
    leaf_crt = cdir / "leaf.crt"
    leaf_ext = cdir / "leaf.ext"
    leaf_ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        encoding="utf-8",
    )
    await openssl.run(
        "req", "-new", *SIG_ALGS[alg],
        "-keyout", leaf_key, "-out", leaf_csr, "-nodes",
        "-subj", "/CN=localhost",
    )
    await openssl.run(
        "x509", "-req", "-in", leaf_csr,
        "-CA", parent_crt, "-CAkey", parent_key, "-CAcreateserial",
        "-out", leaf_crt, "-days", "1", "-extfile", leaf_ext,
    )

    # RFC 8446 §4.4.2: each certificate must certify the one immediately preceding it,
    # so intermediates go closest-to-leaf first after `leaf.crt`.
    chain_pem = cdir / "chain.pem"
    chain_text = "".join(p.read_text(encoding="utf-8") for p in reversed(int_certs))
    chain_pem.write_text(chain_text, encoding="utf-8")

    leaf_der = pem_der_len(leaf_crt.read_text(encoding="utf-8"))
    chain_der = leaf_der + sum(pem_chain_der_lens(chain_text))
    return Credential(
        alg=alg,
        cert=leaf_crt,
        key=leaf_key,
        cert_der_len=leaf_der,
        intermediates=intermediates,
        ca_alg=issuer_alg,
        cert_chain=chain_pem,
        ca_file=root_crt,
        chain_der_len=chain_der,
    )


async def make_slh_dsa_cert_der_len(openssl: OpenSSL, alg: str, workdir: Path) -> int:
    """Generate a self-signed FIPS 205 X.509 certificate and return its DER byte length."""
    if alg not in SLH_DSA_CERT_ONLY_ALGS:
        raise ValueError(
            f"unknown SLH-DSA cert-only algorithm {alg!r}; "
            f"choose from {sorted(SLH_DSA_CERT_ONLY_ALGS)}"
        )
    cert, key = workdir / f"{alg}.crt", workdir / f"{alg}.key"
    await openssl.run(
        "req", "-x509", *SLH_DSA_CERT_ONLY_ALGS[alg],
        "-keyout", key, "-out", cert, "-nodes",
        "-subj", "/CN=localhost", "-days", "1",
    )
    return pem_der_len(cert.read_text(encoding="utf-8"))
