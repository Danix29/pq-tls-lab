<h1 align="center">pq-tls-lab</h1>

<p align="center">
  <strong>What does post-quantum TLS actually cost?</strong><br>
  Byte-exact measurements of TLS 1.3 handshakes with hybrid <b>ML-KEM</b> key exchange,
  <b>ML-DSA</b> certificate chains, and captured TCP segments, checked against the standards.
</p>

<p align="center">
  <a href="https://github.com/Danix29/pq-tls-lab/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Danix29/pq-tls-lab/actions/workflows/ci.yml/badge.svg?style=flat-square"></a>
  <a href="https://github.com/Danix29/pq-tls-lab/releases/tag/v1.3.0"><img alt="Release v1.3.0" src="https://img.shields.io/badge/release-v1.3.0-1f6feb?style=flat-square"></a>
  <img alt="OpenSSL 3.5+" src="https://img.shields.io/badge/OpenSSL-3.5%2B-721412?style=flat-square">
  <img alt="Python 3.11+, standard library only" src="https://img.shields.io/badge/python-3.11%2B%20%C2%B7%20stdlib%20only-3776ab?style=flat-square">
  <img alt="FIPS 203 / 204" src="https://img.shields.io/badge/NIST-FIPS%20203%20%C2%B7%20FIPS%20204-555?style=flat-square">
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-2ea043?style=flat-square"></a>
</p>

---

## At a glance

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/server-bytes-dark.svg">
  <img alt="Stacked bar chart of bytes the server sends in a TLS 1.3 handshake on Linux with OpenSSL 3.5.10, with a vertical IW10 (14.6 KB) reference line. With X25519, ECDSA P-256 needs 756 bytes and ML-DSA-65 needs 9,119; switching to X25519MLKEM768 adds 1,088 bytes to every row." src="docs/server-bytes-light.svg" width="100%">
</picture>

> [!IMPORTANT]
> **Key empirical findings (Linux, OpenSSL 3.5.10, verified against FIPS 203/204 & RFC 10024):**
>
> 1. **Hybrid key exchange is cheap and fixed.** `X25519` → `X25519MLKEM768` adds **+1,176 B** to the client and **+1,088 B** to the server, regardless of certificate type (identical on Windows 3.5.6 and Linux 3.5.10).
> 2. **Authentication is where the bytes are.** With `X25519`, the server sends **756 B** with `ECDSA P-256` vs **9,119 B** with `ML-DSA-65` (**12.1×** more) on a self-signed leaf alone.
> 3. **A single intermediate CA pushes `ML-DSA-65` past TCP `IW10` — costing +1 full RTT.** Leaf + 1 `ML-DSA-65` intermediate sends **15,837 B** (+5,630 B, 12 wire MSS segments). Over an emulated **100 ms RTT** link (`MTU 1500`, real kernel TCP), `ML-DSA-65 (leaf)` finishes in **208.0 ms** (2 RTTs, 1 burst) while `ML-DSA-65 (+1 CA)` jumps to **306.6 ms** (3 RTTs, 2 bursts, **+98.5 ms**).
> 4. **`ClientHello` crosses segment limits before the server does.** `X25519MLKEM768` (`1,388 B`) fits in 1 IPv4 Ethernet segment (`1,448 B` effective MSS) but exceeds IPv6 minimum-MTU MSS (`1,220 B`), while CNSA 2.0's `MLKEM1024` (`1,740 B`) and `SecP384r1MLKEM1024` (`1,837 B`) require **2 segments** even on IPv4 Ethernet.

In short: post-quantum key exchange is cheap enough to deploy today; post-quantum *authentication*
is what strains certificate chains and TCP initial congestion windows, which is why NIST is still
evaluating [additional signature schemes](https://csrc.nist.gov/projects/pqc-dig-sig) and the IETF is
standardizing [Merkle Tree Certificates](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/)
(background notes in [pqc-notes](https://github.com/Danix29/pqc-notes/blob/main/notes/01-standardization-status.md)).

## Contents

- [Quick start](#quick-start)
- [Certificate chains & IW10](#certificate-chains--iw10)
- [ClientHello vs MTU & TCP segment captures](#clienthello-vs-mtu--tcp-segment-captures)
- [Emulated WAN latency (RTT & packet loss)](#emulated-wan-latency-rtt--packet-loss)
- [CPU throughput (loopback)](#cpu-throughput-loopback)
- [How it works](#how-it-works)
- [Verified against the standards](#verified-against-the-standards)
- [Full results](#full-results)
- [Limitations](#limitations)
- [Repository layout](#repository-layout)
- [Roadmap](#roadmap)
- [References](#references)

## Quick start

**One-command reproducible run with Docker** (Alpine 3.22, OpenSSL 3.5.10, Python 3.12, `tcpdump`):

```bash
docker build -t pq-tls-lab .
docker run --rm --entrypoint python3 pq-tls-lab -m unittest -v
docker run --rm -v "$PWD/results:/lab/results" pq-tls-lab \
  --sigs ecdsa-p256,mldsa65 --groups X25519,X25519MLKEM768 --seconds 1 --runs 1 --warmup 1
```

**Local run** (requires **OpenSSL 3.5+** and **Python 3.11+**; zero third-party Python packages):

```bash
git clone https://github.com/Danix29/pq-tls-lab && cd pq-tls-lab
python3 -m unittest -v                                   # 34 tests: parsers, stats, CSV, integrity, charts, FIPS/chain E2E
python3 -m pqtls --warmup 1 --out results/my-run.json    # full matrix
python3 -m pqtls.chains --out results/my-chains.json     # Root -> Intermediate(s) -> Leaf vs IW10
python3 -m pqtls.stats --wan results/linux-openssl-3.5.10-wan.json --matrix results/linux-openssl-3.5.10.json
python3 -m pqtls.export results/linux-openssl-3.5.10.json --out matrix.csv
python3 -m pqtls.plot results/my-run.json docs/ --chains results/my-chains.json \
  --wan results/linux-openssl-3.5.10-wan.json --rustls results/linux-openssl-vs-rustls.json
```

Useful CLI flags on `python3 -m pqtls`:
- `--bytes-only` — measure exact handshake message sizes without running `s_time`.
- `--warmup N` — run and discard `N` `s_time` runs per pair before recording `--runs`.
- `--intermediates {0,1,2}` and `--ca-sig ALG` — test homogeneous or mixed X.509 chains (e.g., `ecdsa-p256` leaf signed by an `mldsa65` CA).

For two-container MTU-1500 TCP segment capture (and optional `tc netem` delay/loss shaping when the
host kernel provides `sch_netem`):

```bash
docker compose -f docker-compose.netem.yml up --build --abort-on-container-exit
# Optional (requires host kernel sch_netem module):
NETEM_ARGS="delay 25ms" docker compose -f docker-compose.netem.yml up --build --abort-on-container-exit
```

The harness finds `openssl` through `$PQTLS_OPENSSL`, then `PATH`, then common install locations,
and refuses to run on anything older than 3.5.

## Certificate chains & IW10

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/chain-bytes-dark.svg">
  <img alt="Stacked bar chart of TLS 1.3 server handshake bytes across self-signed leaves, 1-intermediate chains, 2-intermediate chains, and mixed ECDSA/ML-DSA chains with X25519MLKEM768 compared against IW10 (14,600 B)." src="docs/chain-bytes-light.svg" width="100%">
</picture>

Offline Root CAs are omitted from the TLS wire per RFC 8446 §4.4.2; intermediates are sent via
`s_server -cert_chain` and verified against the root via `s_client -CAfile` (`Verify return code: 0`).
Raw data: [`results/linux-openssl-3.5.10-chains.json`](results/linux-openssl-3.5.10-chains.json).

| Chain scenario (`X25519MLKEM768`) | Leaf DER | Chain DER | Certificate msg | CertificateVerify | Server sent | Δ vs leaf | IW10 (14,600 B) |
|---|--:|--:|--:|--:|--:|--:|---|
| ECDSA P-256 (leaf) | 385 | 385 | 398 | 79 | 1,844 | — | Fits |
| ECDSA P-256 (+1 CA) | 462 | 885 | 903 | 79 | 2,349 | +505 | Fits |
| Ed25519 (leaf) | 320 | 320 | 333 | 72 | 1,772 | — | Fits |
| Ed25519 (+1 CA) | 399 | 757 | 775 | 72 | 2,214 | +442 | Fits |
| RSA-2048 (leaf) | 781 | 781 | 794 | 264 | 2,425 | — | Fits |
| RSA-2048 (+1 CA) | 859 | 1,677 | 1,695 | 264 | 3,326 | +901 | Fits |
| ML-DSA-44 (leaf) | 3,981 | 3,981 | 3,994 | 2,428 | 7,789 | — | Fits |
| ML-DSA-44 (+1 CA) | 4,059 | 8,077 | 8,095 | 2,428 | 11,890 | +4,101 | Fits |
| ML-DSA-65 (leaf) | 5,510 | 5,510 | 5,523 | 3,317 | 10,207 | — | Fits |
| **ML-DSA-65 (+1 CA)** | **5,588** | **11,135** | **11,153** | **3,317** | **15,837** | **+5,630** | **Exceeds (+1,237 B)** |
| **ML-DSA-65 (+2 CAs)** | **5,588** | **16,692** | **16,715** | **3,317** | **21,421** | **+11,214** | **Exceeds (+6,821 B)** |
| ECDSA leaf + ML-DSA-65 CA | 3,705 | 9,252 | 9,270 | 79 | 10,716 | +8,872 | Fits |
| ML-DSA-65 leaf + ECDSA CA | 2,346 | 2,768 | 2,786 | 3,317 | 7,470 | -2,737 | Fits |
| ML-DSA-87 (leaf) | 7,468 | 7,468 | 7,481 | 4,635 | 13,483 | — | Fits |
| **ML-DSA-87 (+1 CA)** | **7,546** | **15,051** | **15,069** | **4,635** | **21,071** | **+7,588** | **Exceeds (+6,471 B)** |

Note the subtle result on `ML-DSA-65 leaf + ECDSA CA`: replacing the self-signature inside the
leaf certificate with an ECDSA signature removes 3,164 B from the leaf itself, so adding a 422 B
ECDSA intermediate results in **2,737 B less** than a self-signed ML-DSA-65 leaf.

### Does RFC 8879 certificate compression rescue `IW10`? No.

Measured by [`scripts/cert_compression_check.py`](scripts/cert_compression_check.py) on real OpenSSL 3.5.10 DER chains (raw data: [`results/linux-openssl-3.5.10-compression.json`](results/linux-openssl-3.5.10-compression.json) · [`results/linux-openssl-3.5.10-compression.md`](results/linux-openssl-3.5.10-compression.md)):

| Chain scenario | DER bytes | Entropy (bits/B) | `zlib-9` (savings) | `LZMA` (savings) | Est. flight w/ `zlib` | `IW10` (14,600 B) |
|---|--:|--:|--:|--:|--:|---|
| ECDSA P-256 (+1 CA) | 885 | 6.978 | 672 B (24.1%) | 716 B (19.1%) | 2,128 B | Fits |
| Ed25519 (+1 CA) | 757 | 6.851 | 576 B (23.9%) | 624 B (17.6%) | 2,024 B | Fits |
| RSA-2048 (+1 CA) | 1,677 | 7.583 | 1,489 B (11.2%) | 1,500 B (10.6%) | 3,129 B | Fits |
| **ML-DSA-65 (+1 CA)** | **11,135** | **7.976** | **10,953 B (1.6%)** | **11,084 B (0.5%)** | **15,646 B** | **Exceeds (+1,046 B)** |
| **ML-DSA-65 (+2 CAs)** | **16,692** | **7.981** | **16,290 B (2.4%)** | **16,468 B (1.3%)** | **21,005 B** | **Exceeds (+6,405 B)** |
| **ML-DSA-87 (+1 CA)** | **15,051** | **7.984** | **14,894 B (1.0%)** | **15,064 B (-0.1%)** | **20,905 B** | **Exceeds (+6,305 B)** |

Because ML-DSA public keys and signatures are nearly uniform random bytes (~`7.98` of `8.00` bits/byte Shannon entropy), RFC 8879 `zlib` trims only **1.0–2.4%** — leaving `ML-DSA-65 (+1 CA)` **1,046 B over `IW10`**. (Estimate accounts for RFC 8879's +5 B framing inside `CompressedCertificate`.)

## ClientHello vs MTU & TCP segment captures

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/client-bytes-dark.svg">
  <img alt="Horizontal bar chart of TLS 1.3 ClientHello sizes for 7 groups from X25519 (212 B) to SecP384r1MLKEM1024 (1,837 B), with vertical lines at IPv6 minimum MSS (1,220 B) and IPv4 Ethernet MSS (1,460 B)." src="docs/client-bytes-light.svg" width="100%">
</picture>

Captured on a two-container Docker bridge (`mtu=1500`, negotiated `MSS=1460`, TCP timestamps enabled → **`1,448 B` effective MSS**) using `tcpdump --immediate-mode` and parsed by [`scripts/netem_capture.py`](scripts/netem_capture.py) (stdlib-only PCAP/IPv4/TCP parser). Raw data: [`results/linux-openssl-3.5.10-tcp-segments.json`](results/linux-openssl-3.5.10-tcp-segments.json).

| Scenario | Group | Eff. MSS | ClientHello wire segs | Server flight wire segs | Server flight B | Server TLS B | IW10 (10 segs) |
|---|---|--:|--:|--:|--:|--:|---|
| ECDSA P-256 · X25519 (leaf) | `X25519` | 1,448 B | 1 | 1 | 758 | 758 | Fits (1 seg) |
| ECDSA P-256 · X25519MLKEM768 (leaf) | `X25519MLKEM768` | 1,448 B | 1 | 2 | 1,844 | 1,844 | Fits (2 segs) |
| ECDSA P-256 · MLKEM1024 (leaf) | `MLKEM1024` | 1,448 B | **2** | 2 | 2,294 | 2,294 | Fits (2 segs) |
| ECDSA P-256 · SecP384r1MLKEM1024 (leaf) | `SecP384r1MLKEM1024` | 1,448 B | **2** | 2 | 2,389 | 2,389 | Fits (2 segs) |
| ML-DSA-65 · X25519MLKEM768 (leaf) | `X25519MLKEM768` | 1,448 B | 1 | 8 | 10,207 | 10,207 | Fits (8 segs) |
| **ML-DSA-65 · X25519MLKEM768 (+1 CA)** | `X25519MLKEM768` | 1,448 B | 1 | **12** | **15,837** | **15,837** | **Exceeds (12 segs)** |
| **ML-DSA-87 · X25519MLKEM768 (+1 CA)** | `X25519MLKEM768` | 1,448 B | 1 | **17** | **21,071** | **21,071** | **Exceeds (17 segs)** |

Docker `veth` interfaces apply TSO/GSO (`tso_observed: true`), coalescing consecutive bytes inside
virtual frames; wire MSS segments are computed as `sum(ceil(pkt_payload_len / 1448))` across the
actual captured server packets. Notice that `Server flight B` matches `Server TLS B` to the exact
single byte in every row (and even with idealized single-stream coalescing, `ceil(15,837 / 1,448) = 11`
segments still exceeds `IW10`).

## Emulated WAN latency (RTT & packet loss)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/wan-latency-dark.svg">
  <img alt="Paired horizontal bar chart of TLS 1.3 handshake time (SYN to Finished) over emulated MTU-1500 L3 TUN links: Transatlantic 100 ms median clearly jumps from ~208 ms (2 RTTs, 1 burst) on ML-DSA-65 leaf to ~307 ms (3 RTTs, 2 bursts) with 1 intermediate CA; Mobile 60 ms with 1% loss shows median and p90 whisker." src="docs/wan-latency-light.svg" width="100%">
</picture>

Measured with **real Linux kernel TCP** inside paired `ip netns` namespaces connected by a pure-stdlib L3 `/dev/net/tun` link emulator ([`scripts/wan_bench.py`](scripts/wan_bench.py), `mtu=1500`, zero `veth` TSO coalescing, `max_seg_bytes=1,448 B`, `ip tcp_metrics flush` before every trial, deterministic seed `42`). Raw data: [`results/linux-openssl-3.5.10-wan.json`](results/linux-openssl-3.5.10-wan.json) · [`results/linux-openssl-3.5.10-wan.md`](results/linux-openssl-3.5.10-wan.md).

| Scenario | LAN 1 ms | Regional 25 ms | Transatlantic 100 ms | Bursts (100 ms) | Server segs (100 ms) | Mobile 60 ms, 1% loss p50 (p90) |
|---|--:|--:|--:|--:|--:|--:|
| ECDSA P-256 · X25519 (leaf) | 7.3 ms | 57.7 ms | 205.3 ms | 1 | 1 | 125.1 (125.8) ms |
| ECDSA P-256 · X25519MLKEM768 (leaf) | 8.2 ms | 57.7 ms | 206.1 ms | 1 | 2 | 125.5 (126.4) ms |
| ECDSA P-256 · MLKEM1024 (leaf) | 7.7 ms | 56.5 ms | 205.7 ms | 1 | 2 | 125.8 (**1,145.6**) ms |
| ML-DSA-65 · X25519MLKEM768 (leaf) | 8.9 ms | 60.6 ms | 208.0 ms | 1 | 8 | 128.1 (191.5) ms |
| **ML-DSA-65 · X25519MLKEM768 (+1 CA)** | 10.1 ms | **83.4 ms** | **306.6 ms** | **2** | **12** | **186.9 (188.0) ms** |
| **ML-DSA-65 · X25519MLKEM768 (+2 CAs)** | 12.6 ms | **87.3 ms** | **308.5 ms** | **2** | **15** | **188.8 (192.7) ms** |
| **ML-DSA-87 · X25519MLKEM768 (+1 CA)** | 12.3 ms | **87.3 ms** | **308.5 ms** | **2** | **15** | **188.9 (192.6) ms** |

What the wire confirms:
- **Exact +1 RTT cliff across `IW10`:** at 25 ms RTT, latency jumps `60.6 → 83.4 ms` (`+22.9 ms`); at 100 ms RTT, it jumps `208.0 → 306.6 ms` (`+98.5 ms`); at 60 ms RTT (1% loss), the median jumps `128.1 → 186.9 ms` (`+58.8 ms`).
- **Nonparametric significance (`python3 -m pqtls.stats`):** `ML-DSA-65 (leaf)` vs `ML-DSA-65 (+1 CA)` yields Mann–Whitney `U = 0.0, p = 0.0088, r = -1.00` at 25 ms (`95% CI: 57.3–64.9` vs `82.9–84.2 ms`), `U = 0.0, p = 0.0090, r = -1.00` at 100 ms (`207.1–213.1` vs `306.0–307.1 ms`), and `U = 115.0, p = 0.0001, r = -0.63` at 60 ms / 1% loss (`n = 25` each; `127.3–131.8` vs `186.3–187.2 ms`).
- **1-second TCP RTO tails under 1% loss:** with `25` seeded trials, the 2-segment `MLKEM1024` `ClientHello` hit 3 RTO timeouts (`1,145.6–1,148.8 ms`, pushing `p90` to `1,145.6 ms`), and `ML-DSA-65 (+1 CA)` hit 2 RTOs (max `1,214.6 ms`, `13` total drops vs `3` on `ECDSA + X25519MLKEM768`).
- **No `sch_netem` required** — reproduce in one command:
  ```bash
  docker run --rm --cap-add NET_ADMIN --cap-add SYS_ADMIN --device /dev/net/tun \
    -v "$PWD:/lab:ro" -w /lab --entrypoint python3 pq-tls-lab \
    scripts/wan_bench.py --stdout-json > wan.json
  ```

## CPU throughput (loopback)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/throughput-dark.svg">
  <img alt="Range dot plot of TLS 1.3 full-handshake throughput on Linux loopback (3 runs x 2 s after 1 warmup), showing median and min-max spread for X25519 and X25519MLKEM768." src="docs/throughput-light.svg" width="100%">
</picture>

On this Linux VM (`OpenSSL 3.5.10`, 3 runs × 2 s after 1 warmup):
- `ECDSA P-256`: **504.7 hs/s** (`X25519`) → **437.7 hs/s** (`X25519MLKEM768`, −13 %) → **226.6 hs/s** with `ML-DSA-65` as well (−55 %).
- **`SecP384r1MLKEM1024` vs pure `MLKEM1024`:** pure `MLKEM1024` achieves **510.8 hs/s** with `ECDSA P-256` (within 5 % of pure `MLKEM768` at **536.5 hs/s**), whereas `SecP384r1MLKEM1024` drops to **217.9 hs/s** because of `secp384r1` ECDH cost in OpenSSL, not ML-KEM-1024.

## How it works

```mermaid
sequenceDiagram
    autonumber
    participant B as pqtls.bench / pqtls.chains
    participant S as openssl s_server
    participant C as openssl s_client / s_time
    B->>B: generate leaf cert (or Root -> Intermediate(s) -> Leaf)
    B->>S: start on 127.0.0.1, -tls1_3, -groups <group> [-cert_chain]
    B->>C: s_client -groups <group> -msg [-CAfile root.crt]
    C->>S: one full TLS 1.3 handshake
    C-->>B: per-message sizes, negotiated group, Verify return code
    B->>B: abort unless negotiated group matches (and Verify code == 0 for chains)
    B->>C: optional warmup + s_time -new, pinned via OPENSSL_CONF
    C->>S: full handshakes for N seconds (x3 runs)
    C-->>B: handshakes, min-median-max spread, and client user CPU
```

Key invariants:
- **Single group offered on both ends:** avoids `HelloRetryRequest`; the parser rejects duplicate handshake messages.
- **Strict group pinning for `s_time`:** `s_time` has no `-groups` flag, so the client is pinned via a validated temporary `OPENSSL_CONF` (`MinProtocol = TLSv1.3`, `Groups = <group>`). A negative-control test asserts zero handshakes succeed on mismatch.
- **Verified certificate chains:** OpenSSL `s_server -cert` sends only the first certificate in a PEM file, so intermediates are passed explicitly via `-cert_chain` and validated against the offline root (`Verify return code: 0`).
- **One combination at a time** so processes never contend for CPU.

## Verified against the standards

| Check | Expected | Source |
|---|---|---|
| `ServerHello` delta (`X25519` → `X25519MLKEM768`) | **+1,088 B** | FIPS 203 (Table 3), RFC 10024 |
| `ClientHello` delta (`X25519` → `X25519MLKEM768`) | **+1,184 B − 8 B** ¹ | FIPS 203 (Table 3), RFC 10024 |
| `ServerHello` delta (`X25519` → `MLKEM1024`) | **+1,536 B** (`1,568 − 32`) | FIPS 203 (Table 3) |
| `ClientHello` delta (`X25519` → `MLKEM1024`) | **+1,528 B** (`1,568 − 32 − 8` ¹) | FIPS 203 (Table 3) |
| `CertificateVerify` for `ML-DSA-44 / 65 / 87` | **2,420 / 3,309 / 4,627 B** + 8 B framing | FIPS 204 (Table 2) |
| `ML-DSA-65` leaf + 1 intermediate CA | **> 14,600 B** & chain verified (`code 0`) | RFC 6928, RFC 8446 §4.4.2 |

¹ OpenSSL emits the 8-byte `ec_point_formats` extension only when a pure ECDHE group is offered; omitting it saves 8 bytes on pure ML-KEM and PQ/T hybrid offers.

## Full results

### Linux run (primary dataset)

29 Dec 2026 · Linux `6.18.65` x86_64 (Docker `alpine:3.22`) · **OpenSSL 3.5.10** · Python 3.12.16 ·
1 warmup + 3 runs × 2 s per pair (42 rows = 6 signatures × 7 groups).
Raw data: [`results/linux-openssl-3.5.10.json`](results/linux-openssl-3.5.10.json).

<details>
<summary><b>All 42 combinations</b> (Linux OpenSSL 3.5.10, sizes in bytes incl. 4-byte handshake header)</summary>

| Signature | Group | ClientHello | ServerHello | Certificate | CertificateVerify | Client sent | Server sent | Handshakes/s (median, min–max) | Client CPU ms/hs (median) |
|---|---|--:|--:|--:|--:|--:|--:|--:|--:|
| ecdsa-p256 | X25519 | 212 | 122 | 398 | 79 | 297 | 756 | 504.7 (467.1–571.5) | 0.839 |
| ecdsa-p256 | secp256r1 | 245 | 155 | 398 | 79 | 330 | 789 | 576.9 (569.1–599.0) | 0.769 |
| ecdsa-p256 | X25519MLKEM768 | 1388 | 1210 | 398 | 78 | 1473 | 1843 | 437.7 (429.8–465.7) | 1.067 |
| ecdsa-p256 | SecP256r1MLKEM768 | 1421 | 1243 | 398 | 79 | 1506 | 1877 | 437.9 (428.8–438.7) | 1.036 |
| ecdsa-p256 | MLKEM768 | 1356 | 1178 | 398 | 79 | 1441 | 1812 | 536.5 (533.2–551.7) | 0.907 |
| ecdsa-p256 | MLKEM1024 | 1740 | 1658 | 398 | 80 | 1825 | 2293 | 510.8 (510.0–511.9) | 0.945 |
| ecdsa-p256 | SecP384r1MLKEM1024 | 1837 | 1755 | 398 | 78 | 1922 | 2388 | 217.9 (213.8–219.2) | 2.231 |
| ed25519 | X25519 | 212 | 122 | 333 | 72 | 297 | 684 | 619.7 (603.4–622.0) | 0.748 |
| ed25519 | secp256r1 | 245 | 155 | 333 | 72 | 330 | 717 | 574.9 (564.7–583.8) | 0.794 |
| ed25519 | X25519MLKEM768 | 1388 | 1210 | 333 | 72 | 1473 | 1772 | 450.0 (424.2–452.5) | 1.067 |
| ed25519 | SecP256r1MLKEM768 | 1421 | 1243 | 333 | 72 | 1506 | 1805 | 457.9 (454.1–461.5) | 1.019 |
| ed25519 | MLKEM768 | 1356 | 1178 | 333 | 72 | 1441 | 1740 | 531.0 (511.7–554.7) | 0.898 |
| ed25519 | MLKEM1024 | 1740 | 1658 | 333 | 72 | 1825 | 2220 | 511.3 (508.1–512.0) | 0.970 |
| ed25519 | SecP384r1MLKEM1024 | 1837 | 1755 | 333 | 72 | 1922 | 2317 | 207.8 (199.9–215.1) | 2.317 |
| rsa-2048 | X25519 | 212 | 122 | 794 | 264 | 297 | 1337 | 425.9 (420.6–434.2) | 0.642 |
| rsa-2048 | secp256r1 | 245 | 155 | 794 | 264 | 330 | 1370 | 398.7 (386.7–407.7) | 0.711 |
| rsa-2048 | X25519MLKEM768 | 1388 | 1210 | 794 | 264 | 1473 | 2425 | 345.0 (341.9–350.8) | 0.919 |
| rsa-2048 | SecP256r1MLKEM768 | 1421 | 1243 | 794 | 264 | 1506 | 2458 | 323.9 (308.1–333.2) | 1.040 |
| rsa-2048 | MLKEM768 | 1356 | 1178 | 794 | 264 | 1441 | 2393 | 354.2 (344.2–360.4) | 0.873 |
| rsa-2048 | MLKEM1024 | 1740 | 1658 | 794 | 264 | 1825 | 2873 | 350.0 (340.0–362.7) | 0.910 |
| rsa-2048 | SecP384r1MLKEM1024 | 1837 | 1755 | 794 | 264 | 1922 | 2970 | 183.9 (180.4–186.1) | 2.151 |
| mldsa44 | X25519 | 212 | 122 | 3994 | 2428 | 297 | 6701 | 314.7 (313.5–319.6) | 0.957 |
| mldsa44 | secp256r1 | 245 | 155 | 3994 | 2428 | 330 | 6734 | 305.3 (296.9–307.5) | 1.040 |
| mldsa44 | X25519MLKEM768 | 1388 | 1210 | 3994 | 2428 | 1473 | 7789 | 267.8 (266.6–273.9) | 1.269 |
| mldsa44 | SecP256r1MLKEM768 | 1421 | 1243 | 3994 | 2428 | 1506 | 7822 | 253.2 (247.5–265.8) | 1.306 |
| mldsa44 | MLKEM768 | 1356 | 1178 | 3994 | 2428 | 1441 | 7757 | 292.4 (269.9–292.6) | 1.162 |
| mldsa44 | MLKEM1024 | 1740 | 1658 | 3994 | 2428 | 1825 | 8237 | 282.9 (274.9–297.8) | 1.213 |
| mldsa44 | SecP384r1MLKEM1024 | 1837 | 1755 | 3994 | 2428 | 1922 | 8334 | 179.4 (174.7–184.2) | 2.441 |
| mldsa65 | X25519 | 212 | 122 | 5523 | 3317 | 297 | 9119 | 209.0 (186.3–231.8) | 1.278 |
| mldsa65 | secp256r1 | 245 | 155 | 5523 | 3317 | 330 | 9152 | 227.7 (227.2–237.6) | 1.217 |
| mldsa65 | X25519MLKEM768 | 1388 | 1210 | 5523 | 3317 | 1473 | 10207 | 226.6 (216.0–234.8) | 1.349 |
| mldsa65 | SecP256r1MLKEM768 | 1421 | 1243 | 5523 | 3317 | 1506 | 10240 | 226.2 (224.3–232.8) | 1.431 |
| mldsa65 | MLKEM768 | 1356 | 1178 | 5523 | 3317 | 1441 | 10175 | 232.9 (229.1–233.4) | 1.271 |
| mldsa65 | MLKEM1024 | 1740 | 1658 | 5523 | 3317 | 1825 | 10655 | 225.2 (221.9–225.2) | 1.376 |
| mldsa65 | SecP384r1MLKEM1024 | 1837 | 1755 | 5523 | 3317 | 1922 | 10752 | 151.7 (147.3–157.4) | 2.703 |
| mldsa87 | X25519 | 212 | 122 | 7481 | 4635 | 297 | 12395 | 193.3 (191.9–197.3) | 1.483 |
| mldsa87 | secp256r1 | 245 | 155 | 7481 | 4635 | 330 | 12428 | 192.0 (160.5–194.0) | 1.493 |
| mldsa87 | X25519MLKEM768 | 1388 | 1210 | 7481 | 4635 | 1473 | 13483 | 184.3 (181.2–187.4) | 1.746 |
| mldsa87 | SecP256r1MLKEM768 | 1421 | 1243 | 7481 | 4635 | 1506 | 13516 | 182.1 (181.7–185.3) | 1.835 |
| mldsa87 | MLKEM768 | 1356 | 1178 | 7481 | 4635 | 1441 | 13451 | 202.8 (195.5–209.6) | 1.608 |
| mldsa87 | MLKEM1024 | 1740 | 1658 | 7481 | 4635 | 1825 | 13931 | 181.7 (180.4–193.7) | 1.719 |
| mldsa87 | SecP384r1MLKEM1024 | 1837 | 1755 | 7481 | 4635 | 1922 | 14028 | 137.4 (128.8–141.9) | 3.075 |

</details>

### Baseline Windows run (OpenSSL 3.5.6, 11 Nov 2026)

30 rows (5 groups, self-signed leaf, Intel laptop): [`results/windows-openssl-3.5.6.json`](results/windows-openssl-3.5.6.json) · [`results/windows-openssl-3.5.6.md`](results/windows-openssl-3.5.6.md).
Server byte totals match the Linux OpenSSL 3.5.10 run byte-for-byte on every fixed-length signature;
`ClientHello` is 7 bytes shorter on Linux OpenSSL 3.5.10 (`1,388 B` vs `1,395 B`).

### Stack comparison: OpenSSL 3.5.10 vs `rustls 0.23` (`aws-lc-rs`)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/stack-comparison-dark.svg">
  <img alt="Paired horizontal bar chart comparing OpenSSL 3.5.10 and rustls 0.23.49 (aws-lc-rs) handshake throughput across 10 shared signature and group pairs, showing 1.42x to 1.76x speedup for rustls." src="docs/stack-comparison-light.svg" width="100%">
</picture>

29 Dec 2026 · Same OpenSSL 3.5.10 `s_server` (`--network host`, `Root CA -> Leaf` chain with
`SAN=DNS:localhost,IP:127.0.0.1`) · 1 warmup + 3 × 2 s per row ·
`rustls 0.23.49` + `aws-lc-rs 1.20.0` (release binary).
Raw data: [`results/linux-openssl-vs-rustls.json`](results/linux-openssl-vs-rustls.json) · [`results/linux-openssl-vs-rustls.md`](results/linux-openssl-vs-rustls.md).

`rustls 0.23` supports hybrid PQ key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`), but does not yet verify `draft-ietf-tls-mldsa` certificates, so the
comparison covers the 2 signatures × 5 groups shared by both stacks:

| Signature | Group | OpenSSL CH (B) | rustls CH (B) | OpenSSL hs/s (min–max) | rustls hs/s (min–max) | Ratio (rustls/OpenSSL) |
|---|---|--:|--:|--:|--:|--:|
| ecdsa-p256 | X25519 | 212 | 215 | 515.6 (514.7–518.1) | 782.8 (716.1–797.5) | 1.52× |
| ecdsa-p256 | secp256r1 | 245 | 248 | 522.9 (510.0–527.7) | 786.5 (778.1–801.8) | 1.50× |
| ecdsa-p256 | X25519MLKEM768 | 1,388 | 1,399 | 435.9 (432.8–448.2) | 653.8 (624.5–666.6) | 1.50× |
| ecdsa-p256 | SecP256r1MLKEM768 | 1,421 | 1,432 | 431.0 (413.4–445.2) | 611.2 (576.5–630.6) | 1.42× |
| ecdsa-p256 | SecP384r1MLKEM1024 | 1,837 | 1,848 | 215.5 (213.2–218.9) | 355.6 (336.6–361.0) | 1.65× |
| ed25519 | X25519 | 212 | 215 | 528.2 (520.1–545.7) | 841.5 (824.1–873.5) | 1.59× |
| ed25519 | secp256r1 | 245 | 248 | 514.0 (485.2–525.2) | 779.4 (763.6–815.9) | 1.52× |
| ed25519 | X25519MLKEM768 | 1,388 | 1,399 | 411.3 (408.3–425.8) | 695.4 (675.9–702.1) | 1.69× |
| ed25519 | SecP256r1MLKEM768 | 1,421 | 1,432 | 395.3 (394.7–409.1) | 639.6 (632.3–650.1) | 1.62× |
| ed25519 | SecP384r1MLKEM1024 | 1,837 | 1,848 | 207.3 (203.9–209.8) | 365.4 (356.7–374.1) | 1.76× |

Key observations:
- **`rustls` `ClientHello` grows by the exact FIPS 203 `ek` (`+1,184 B`):** `1,399 − 215 = 1,184 B`, because `rustls` never sends TLS 1.2's `ec_point_formats` extension on TLS 1.3 offers (unlike OpenSSL's `−8 B` offset).
- **`rustls + aws-lc-rs` completes `1.42×–1.76×` more handshakes/s** against the same `s_server` process (`s_time` wall time is measured inside the container, excluding Docker startup overhead).
- **Both stacks take the `secp384r1` hit:** switching from `SecP256r1MLKEM768` to `SecP384r1MLKEM1024` cuts throughput by **−50 %** on OpenSSL and **−42 %** on `rustls` (`ecdsa-p256`).

## Limitations

> [!WARNING]
> **Read these before quoting throughput or latency numbers from this repository.**
>
> - **Loopback throughput measures CPU only** (shared host CPU, no RTT or packet loss). In the Linux VM container, run-to-run spread reaches 22 % (`mldsa65 + X25519`: 186.3–231.8 hs/s), so small differences (<15 %) are noise. Absolute `hs/s` differs strongly across CPUs (compare relative ratios within one environment only).
> - **L3 TUN WAN emulator instead of `tc netem`:** this build host's kernel omits `sch_netem`, so the WAN dataset runs real Linux kernel TCP across paired `ip netns` namespaces bridged by a pure-stdlib `/dev/net/tun` link emulator (`scripts/wan_bench.py`, FIFO delay, seeded uniform packet loss, no TSO coalescing, `ip tcp_metrics flush` before every trial). `docker-compose.netem.yml` remains available for hosts with `sch_netem`.
> - **Docker `veth` TSO/GSO is active** in the bridge capture (`tso_observed: true`), so wire segment counts in the bridge table are computed from captured packet payloads divided by the negotiated effective MSS (`1,448 B`). The L3 TUN WAN capture has no TSO (`max_seg_bytes = 1,448 B`).
> - **No SLH-DSA TLS 1.3 row:** OpenSSL 3.5.10 can generate SLH-DSA X.509 certificates (`slh-dsa-sha2-128f`), but `openssl s_server` rejects them in TLS 1.3 (`ssl_set_cert:unknown certificate type`).
> - **ECDSA lengths jitter by ±1–2 B** because ASN.1 DER signatures have variable length. ML-DSA, Ed25519, and RSA sizes are fixed.
> - **`s_time` ignores user `OPENSSL_CONF`** (overridden to pin the group) and reports whole seconds only; wall time includes a few ms of process startup. In the stack comparison, `s_time` runs in-container (`--network host`, startup excluded from `wall_seconds`) while `pqtls-rustls-client` runs directly on the host.

## Repository layout

```text
pqtls/
  openssl.py             find OpenSSL >= 3.5, run asynchronously with timeouts
  certs.py               self-signed & Root -> Intermediate(s) -> Leaf X.509 chains
  handshake.py           s_server (-cert_chain) / s_client (-CAfile) & -msg parser
  latency.py             s_time throughput pinned via validated OPENSSL_CONF
  bench.py               CLI: matrix, --warmup, --bytes-only, --intermediates, JSON/MD
  chains.py              curated homogeneous, mixed & deep chain matrix vs IW10
  stats.py               nonparametric IQR, CV, bootstrap 95% CI, Mann–Whitney U
  export.py              RFC 4180 CSV exporter for all JSON result schemas
  plot.py                6 light/dark SVG chart sets (stdlib only)
rust/
  Cargo.toml             pqtls-rustls-client (rustls 0.23 + aws-lc-rs)
  src/main.rs            single-group TLS 1.3 client with offline ClientHello unit tests
scripts/
  netem_capture.py       Docker bridge tcpdump capture, stdlib PCAP parser, optional netem
  wan_bench.py           L3 /dev/net/tun + ip netns WAN RTT & loss benchmark (no netem needed)
  compare_rustls.py      side-by-side OpenSSL 3.5.10 vs rustls 0.23 benchmark
  cert_compression_check.py  Shannon entropy & RFC 8879 zlib/LZMA chain compression check
tests/                   unit, stats, integrity & integration tests (FIPS 203/204, chains, WAN, plots)
results/                 Linux 3.5.10 (matrix, chains, compression, TCP segs, WAN, rustls) & Windows 3.5.6
docs/                    12 generated SVGs (light/dark) & social preview
Makefile                 lint, test, rust-test, stats, charts & docker targets
Dockerfile               reproducible Alpine 3.22 + OpenSSL 3.5 container (bundles results/)
docker-compose.netem.yml two-container MTU-1500 bridge setup
pyproject.toml           PEP 621 metadata, `pqtls` entry point, ruff & mypy --strict config
```

## Roadmap

- [x] Per-message handshake sizes and throughput, 6 signatures × 7 groups (Windows 3.5.6 & Linux 3.5.10)
- [x] Size checks against FIPS 203/204, negative control for group pinning, `ruff` + `mypy --strict` + Alpine CI
- [x] Certificate chains with 1–2 intermediate CAs (homogeneous and mixed `ECDSA`/`ML-DSA`) vs `IW10`
- [x] Packet captures (pcap) & wire-MSS TCP segment counting on an MTU-1500 Docker bridge
- [x] Emulated WAN RTT & packet-loss dataset confirming the `IW10` extra-RTT cliff (L3 `/dev/net/tun` + `ip netns`)
- [x] A Rust client on `rustls` (`aws-lc-rs`), to compare stacks
- [x] RFC 8879 certificate-compression negative result & nonparametric bootstrap/Mann–Whitney U statistics

## References

1. NIST, **FIPS 203**, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, Aug 2024. https://csrc.nist.gov/pubs/fips/203/final
2. NIST, **FIPS 204**, *Module-Lattice-Based Digital Signature Standard*, Aug 2024. https://csrc.nist.gov/pubs/fips/204/final
3. IETF, **RFC 10024**, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*, Aug 2026. https://datatracker.ietf.org/doc/rfc10024/
4. IETF, **draft-ietf-tls-mldsa-06**, *Use of ML-DSA in TLS 1.3*, Sep 2026. https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/
5. IETF, **draft-ietf-plants-merkle-tree-certs-09**, *Merkle Tree Certificates*, Dec 2026. https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/
6. IETF, **RFC 8446**, *The Transport Layer Security (TLS) Protocol Version 1.3*. https://www.rfc-editor.org/rfc/rfc8446
7. IETF, **RFC 6928**, *Increasing TCP's Initial Window*. https://www.rfc-editor.org/rfc/rfc6928
8. OpenSSL, **3.5 release notes** (`ML-KEM`, `ML-DSA`, `SLH-DSA`, default `X25519MLKEM768`). https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md

Companion repositories: **[pqc-notes](https://github.com/Danix29/pqc-notes)** ([01: standardization](https://github.com/Danix29/pqc-notes/blob/main/notes/01-standardization-status.md) · [02: HNDL & agility](https://github.com/Danix29/pqc-notes/blob/main/notes/02-hndl-and-crypto-agility.md) · [03: Module-LWE](https://github.com/Danix29/pqc-notes/blob/main/notes/03-lwe-and-module-lwe.md) · [04: side channels](https://github.com/Danix29/pqc-notes/blob/main/notes/04-side-channels-mlkem-mldsa.md) · [05: HQC & diversity](https://github.com/Danix29/pqc-notes/blob/main/notes/05-hqc-and-assumption-diversity.md) · [06: PQ-TLS & MTC](https://github.com/Danix29/pqc-notes/blob/main/notes/06-pq-tls-and-merkle-tree-certs.md) · [07: CT ML-KEM](https://github.com/Danix29/pqc-notes/blob/main/notes/07-constant-time-mlkem-in-practice.md)) · **[mlkem-ct-lab](https://github.com/Danix29/mlkem-ct-lab)** (zero-dependency constant-time FIPS 203 in Rust, 240/240 NIST ACVP, KyberSlash `objdump`, Valgrind/`TIMECOP` & `dudect`).

## Security and license

This is a measurement lab, not a TLS implementation; see [SECURITY.md](SECURITY.md).
Code under the [MIT license](LICENSE). If you use the numbers, please cite the repository
([CITATION.cff](CITATION.cff)).
