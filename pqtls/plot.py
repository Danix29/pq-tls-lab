"""Draw TLS 1.3 handshake SVG charts from results JSON files (light and dark themes).

Standard library only, so charts can be regenerated wherever the benchmark runs:
    python -m pqtls.plot results/linux-openssl-3.5.10.json docs/ \\
        --chains results/linux-openssl-3.5.10-chains.json
"""
from __future__ import annotations

import argparse
import json
import statistics
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

SIGS = [
    ("ecdsa-p256", "ECDSA P-256"),
    ("ed25519", "Ed25519"),
    ("rsa-2048", "RSA-2048"),
    ("mldsa44", "ML-DSA-44"),
    ("mldsa65", "ML-DSA-65"),
    ("mldsa87", "ML-DSA-87"),
]
GROUPS = [("X25519", "X25519"), ("X25519MLKEM768", "X25519MLKEM768")]
CLIENT_GROUP_ORDER = (
    "X25519",
    "secp256r1",
    "MLKEM768",
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "MLKEM1024",
    "SecP384r1MLKEM1024",
)

IW10_BYTES = 14_600
IPV6_MIN_MSS = 1_220  # 1,280 B IPv6 minimum MTU - 40 B IPv6 header - 20 B TCP header
IPV4_ETH_MSS = 1_460  # 1,500 B Ethernet MTU - 20 B IPv4 header - 20 B TCP header

# Categorical slots 1-3 of the reference palette, validated for adjacent-pair CVD separation
# on GitHub's light (#ffffff) and dark (#0d1117) surfaces; "other" is a neutral, not a series.
THEMES: dict[str, dict[str, Any]] = {
    "light": dict(
        surface="#ffffff",
        text="#1f2328",
        muted="#59636e",
        grid="#d1d9e0",
        ref="#b42318",
        ref2="#9a6700",
        series=("#2a78d6", "#eb6834", "#1baf7a"),
        other="#b6bcc3",
    ),
    "dark": dict(
        surface="#0d1117",
        text="#f0f6fc",
        muted="#9198a1",
        grid="#3d444d",
        ref="#f97583",
        ref2="#d29922",
        series=("#3987e5", "#d95926", "#199e70"),
        other="#5c636b",
    ),
}
SEGMENTS = ("ServerHello (key share)", "Certificate", "CertificateVerify", "Other framing")

CHAIN_PLOT_LABELS = (
    "ECDSA P-256 (leaf)",
    "ECDSA P-256 (+1 CA)",
    "ML-DSA-44 (leaf)",
    "ML-DSA-44 (+1 CA)",
    "ML-DSA-65 (leaf)",
    "ML-DSA-65 (+1 CA)",
    "ML-DSA-65 (+2 CAs)",
    "ECDSA leaf + ML-DSA-65 CA",
    "ML-DSA-65 leaf + ECDSA CA",
    "ML-DSA-87 (leaf)",
    "ML-DSA-87 (+1 CA)",
)

W, LEFT, RIGHT = 760, 190, 74
BAR, ROW, GROUP_GAP, TOP = 14, 19, 12, 96
FONT = "-apple-system,BlinkMacSystemFont,'Segoe UI','Noto Sans',Helvetica,Arial,sans-serif"


def segments(result: dict[str, Any]) -> list[int]:
    hs = result["handshake"]
    rec = hs["received"]
    parts = [rec.get("ServerHello", 0), rec.get("Certificate", 0), rec.get("CertificateVerify", 0)]
    return parts + [max(hs["bytes_read"] - sum(parts), 0)]


def _subtitle(env: dict[str, Any] | None, fallback: str) -> str:
    if not env:
        return fallback
    ver = str(env.get("openssl", "OpenSSL 3.5")).split()[:2]
    ver_s = " ".join(ver)
    plat = str(env.get("platform", ""))
    os_name = "Linux" if "Linux" in plat else "Windows" if "Windows" in plat else ""
    where = f"{os_name}, {ver_s}" if os_name else ver_s
    return f"Self-signed leaf certificate, {where}. Totals at the end of each bar."


def _header(width: int, height: int, surface: str, aria: str, title: str, subtitle: str,
            text: str, muted: str) -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" font-family="{FONT}" role="img" '
        f'aria-label="{escape(aria)}">',
        f'<rect width="{width}" height="{height}" fill="{surface}"/>',
        f'<text x="20" y="30" font-size="16" font-weight="600" fill="{text}">'
        f'{escape(title)}</text>',
        f'<text x="20" y="50" font-size="12" fill="{muted}">{escape(subtitle)}</text>',
    ]


def _stacked_bars(
    out: list[str],
    y: int,
    left: int,
    sx: float,
    parts: list[int],
    colors: tuple[str, ...],
    title_prefix: str,
    total: int,
    text_color: str,
) -> None:
    x = float(left)
    for i, (value, color) in enumerate(zip(parts, colors, strict=True)):
        w = value * sx
        if w <= 0:
            continue
        gap = 2 if i < len(parts) - 1 else 0  # 2px surface gap between stacked fills
        draw_w = max(w - gap, 0.5)
        last = i == len(parts) - 1
        title = f"{title_prefix}: {SEGMENTS[i]} {value} B"
        if last and draw_w > 4:
            out.append(
                f'<path d="M{x:.1f},{y} h{draw_w - 4:.1f} a4,4 0 0 1 4,4 v{BAR - 8} '
                f'a4,4 0 0 1 -4,4 h-{draw_w - 4:.1f} z" fill="{color}">'
                f'<title>{escape(title)}</title></path>'
            )
        else:
            out.append(
                f'<rect x="{x:.1f}" y="{y}" width="{draw_w:.1f}" height="{BAR}" '
                f'fill="{color}"><title>{escape(title)}</title></rect>'
            )
        x += w
    out.append(
        f'<text x="{x + 6:.1f}" y="{y + BAR - 2}" font-size="11" '
        f'fill="{text_color}">{total:,}</text>'
    )


def svg(
    results: dict[tuple[str, str], dict[str, Any]],
    theme: str,
    env: dict[str, Any] | None = None,
) -> str:
    t = THEMES[theme]
    colors: tuple[str, ...] = (*t["series"], t["other"])
    totals = [r["handshake"]["bytes_read"] for r in results.values()]
    xmax = 16000 if max(totals) <= 16000 else (max(totals) // 2000 + 1) * 2000
    plot_w = W - LEFT - RIGHT
    sx = plot_w / xmax
    rows_h = len(SIGS) * (len(GROUPS) * ROW + GROUP_GAP)
    height = TOP + rows_h + 34
    out = _header(
        W,
        height,
        t["surface"],
        "Bytes sent by the server in a TLS 1.3 handshake, by signature and key exchange",
        "Bytes the server sends to complete a TLS 1.3 handshake",
        _subtitle(env, "Self-signed leaf certificate, OpenSSL 3.5. Totals at the end of each bar."),
        t["text"],
        t["muted"],
    )
    # Legend
    lx = 20
    for name, color in zip(SEGMENTS, colors, strict=True):
        out.append(f'<rect x="{lx}" y="64" width="10" height="10" rx="2" fill="{color}"/>')
        out.append(
            f'<text x="{lx + 15}" y="73" font-size="12" fill="{t["text"]}">{escape(name)}</text>'
        )
        lx += 15 + 7 * len(name) + 22
    # Grid and axis
    axis_y = TOP + rows_h
    for v in range(0, xmax + 1, 2000):
        x = LEFT + v * sx
        out.append(
            f'<line x1="{x:.1f}" y1="{TOP - 6}" x2="{x:.1f}" y2="{axis_y}" '
            f'stroke="{t["grid"]}" stroke-width="1"/>'
        )
        label = "0" if v == 0 else f"{v // 1000}k"
        out.append(
            f'<text x="{x:.1f}" y="{axis_y + 16}" font-size="11" fill="{t["muted"]}" '
            f'text-anchor="middle">{label}</text>'
        )
    out.append(
        f'<text x="{LEFT + plot_w}" y="{axis_y + 30}" font-size="11" fill="{t["muted"]}" '
        f'text-anchor="end">bytes</text>'
    )
    # IW10 reference line (RFC 6928: 10 x 1,460 B MSS)
    iw_x = LEFT + IW10_BYTES * sx
    out.append(
        f'<line x1="{iw_x:.1f}" y1="{TOP - 10}" x2="{iw_x:.1f}" y2="{axis_y}" '
        f'stroke="{t["ref"]}" stroke-width="1.5" stroke-dasharray="4,3"/>'
    )
    out.append(
        f'<text x="{iw_x - 4:.1f}" y="{TOP - 12}" font-size="10" font-weight="600" '
        f'fill="{t["ref"]}" text-anchor="end">IW10 (14.6 KB)</text>'
    )
    # Bars
    y = TOP
    for sig, sig_label in SIGS:
        out.append(
            f'<text x="20" y="{y + ROW - 4}" font-size="13" font-weight="600" '
            f'fill="{t["text"]}">{escape(sig_label)}</text>'
        )
        for group, group_label in GROUPS:
            r = results[(sig, group)]
            out.append(
                f'<text x="{LEFT - 8}" y="{y + BAR - 2}" font-size="11" fill="{t["muted"]}" '
                f'text-anchor="end">{escape(group_label)}</text>'
            )
            _stacked_bars(
                out, y, LEFT, sx, segments(r), colors,
                f"{sig_label}, {group_label}", r["handshake"]["bytes_read"], t["text"],
            )
            y += ROW
        y += GROUP_GAP
    out.append("</svg>")
    return "\n".join(out) + "\n"


def client_svg(
    results: dict[tuple[str, str], dict[str, Any]],
    theme: str,
    env: dict[str, Any] | None = None,
) -> str:
    t = THEMES[theme]
    by_group: dict[str, int] = {}
    for (_sig, grp), r in results.items():
        if grp not in by_group:
            by_group[grp] = int(r["handshake"]["sent"].get("ClientHello", 0))
    ordered_groups = [g for g in CLIENT_GROUP_ORDER if g in by_group]
    for g in sorted(by_group):
        if g not in ordered_groups:
            ordered_groups.append(g)

    left, right, top = 160, 74, 92
    row_h, bar_h = 28, 16
    plot_w = W - left - right
    max_val = max(by_group.values()) if by_group else IPV4_ETH_MSS
    xmax = max(2000, ((max_val + 199) // 200) * 200)
    sx = plot_w / xmax
    rows_h = len(ordered_groups) * row_h
    height = top + rows_h + 38

    subtitle = "Handshake bytes; add +5 B TLS record header (−12 B MSS with TCP timestamps)."
    if env and "openssl" in env:
        ver_s = " ".join(str(env["openssl"]).split()[:2])
        subtitle = (
            f"{ver_s}. Handshake bytes; add +5 B TLS record header (−12 B MSS with TCP timestamps)."
        )
    out = _header(
        W, height, t["surface"],
        "TLS 1.3 ClientHello size by key-exchange group vs IPv6 and IPv4 Ethernet MSS",
        "ClientHello size by key-exchange group vs TCP segment limits",
        subtitle, t["text"], t["muted"],
    )
    axis_y = top + rows_h
    step = 400 if xmax <= 2400 else 500
    for v in range(0, xmax + 1, step):
        x = left + v * sx
        out.append(
            f'<line x1="{x:.1f}" y1="{top - 6}" x2="{x:.1f}" y2="{axis_y}" '
            f'stroke="{t["grid"]}" stroke-width="1"/>'
        )
        out.append(
            f'<text x="{x:.1f}" y="{axis_y + 16}" font-size="11" fill="{t["muted"]}" '
            f'text-anchor="middle">{v:,}</text>'
        )
    out.append(
        f'<text x="{left + plot_w}" y="{axis_y + 32}" font-size="11" fill="{t["muted"]}" '
        f'text-anchor="end">bytes</text>'
    )
    # MSS reference lines
    for val, label, color, align, dy in (
        (IPV6_MIN_MSS, "IPv6 min MSS · 1,220 B", t["ref2"], "end", -18),
        (IPV4_ETH_MSS, "IPv4 Eth MSS · 1,460 B", t["ref"], "start", -6),
    ):
        rx = left + val * sx
        out.append(
            f'<line x1="{rx:.1f}" y1="{top - 10}" x2="{rx:.1f}" y2="{axis_y}" '
            f'stroke="{color}" stroke-width="1.5" stroke-dasharray="4,3"/>'
        )
        tx = rx - 4 if align == "end" else rx + 4
        out.append(
            f'<text x="{tx:.1f}" y="{top + dy}" font-size="10" font-weight="600" '
            f'fill="{color}" text-anchor="{align}">{escape(label)}</text>'
        )

    y = top + 6
    for grp in ordered_groups:
        val = by_group[grp]
        is_pq = "MLKEM" in grp
        color = t["series"][1] if is_pq else t["series"][0]
        bw = max(val * sx, 1.0)
        out.append(
            f'<text x="{left - 10}" y="{y + bar_h - 3}" font-size="12" '
            f'fill="{t["text"]}" text-anchor="end">{escape(grp)}</text>'
        )
        title = f"{grp}: ClientHello {val:,} B"
        if bw > 4:
            out.append(
                f'<path d="M{left},{y} h{bw - 4:.1f} a4,4 0 0 1 4,4 v{bar_h - 8} '
                f'a4,4 0 0 1 -4,4 h-{bw - 4:.1f} z" fill="{color}">'
                f'<title>{escape(title)}</title></path>'
            )
        else:
            out.append(
                f'<rect x="{left}" y="{y}" width="{bw:.1f}" height="{bar_h}" fill="{color}">'
                f'<title>{escape(title)}</title></rect>'
            )
        out.append(
            f'<text x="{left + bw + 6:.1f}" y="{y + bar_h - 3}" font-size="11" '
            f'fill="{t["text"]}">{val:,} B</text>'
        )
        y += row_h
    out.append("</svg>")
    return "\n".join(out) + "\n"


def _run_stats(result: dict[str, Any]) -> tuple[float, float, float]:
    runs = result.get("runs") or []
    rates = [
        float(run["connections"]) / float(run["wall_seconds"])
        for run in runs
        if float(run.get("wall_seconds", 0)) > 0
    ]
    if not rates:
        med = float(result.get("median_per_second", 0.0))
        return med, med, med
    return min(rates), statistics.median(rates), max(rates)


def throughput_svg(
    results: dict[tuple[str, str], dict[str, Any]],
    theme: str,
    env: dict[str, Any] | None = None,
) -> str:
    t = THEMES[theme]
    left, right, top = 190, 90, 96
    row_h, group_gap = 19, 12
    plot_w = W - left - right

    stats_map: dict[tuple[str, str], tuple[float, float, float]] = {}
    max_rate = 0.0
    for sig, _ in SIGS:
        for grp, _ in GROUPS:
            st = _run_stats(results[(sig, grp)])
            stats_map[(sig, grp)] = st
            max_rate = max(max_rate, st[2])
    step = 200 if max_rate <= 1600 else 500
    xmax = max(step, (int(max_rate) // step + 1) * step)
    sx = plot_w / xmax
    rows_h = len(SIGS) * (len(GROUPS) * row_h + group_gap)
    height = top + rows_h + 36

    plat = str(env.get("platform", "")) if env else ""
    runs_n = env.get("runs", 3) if env else 3
    secs = env.get("seconds_per_run", 3) if env else 3
    os_name = "Linux" if "Linux" in plat else "Windows" if "Windows" in plat else "Loopback"
    subtitle = (
        f"{os_name} loopback, {runs_n} runs × {secs} s. Dot = median; bar = min–max across runs."
    )
    out = _header(
        W, height, t["surface"],
        "TLS 1.3 handshake throughput in handshakes per second, showing median and min-max range",
        "TLS 1.3 full-handshake throughput (loopback CPU)",
        subtitle, t["text"], t["muted"],
    )
    # Legend
    lx = 20
    for (_grp, label), color in zip(GROUPS, t["series"][:2], strict=True):
        out.append(f'<circle cx="{lx + 5}" cy="69" r="4.5" fill="{color}"/>')
        out.append(
            f'<text x="{lx + 15}" y="73" font-size="12" fill="{t["text"]}">{escape(label)}</text>'
        )
        lx += 15 + 7 * len(label) + 24
    out.append(
        f'<line x1="{lx}" y1="69" x2="{lx + 18}" y2="69" stroke="{t["muted"]}" stroke-width="2.5"/>'
    )
    out.append(
        f'<circle cx="{lx + 9}" cy="69" r="3.5" fill="{t["text"]}"/>'
    )
    out.append(
        f'<text x="{lx + 24}" y="73" font-size="12" fill="{t["muted"]}">median (min–max)</text>'
    )
    axis_y = top + rows_h
    for v in range(0, xmax + 1, step):
        x = left + v * sx
        out.append(
            f'<line x1="{x:.1f}" y1="{top - 6}" x2="{x:.1f}" y2="{axis_y}" '
            f'stroke="{t["grid"]}" stroke-width="1"/>'
        )
        out.append(
            f'<text x="{x:.1f}" y="{axis_y + 16}" font-size="11" fill="{t["muted"]}" '
            f'text-anchor="middle">{v:,}</text>'
        )
    out.append(
        f'<text x="{left + plot_w}" y="{axis_y + 31}" font-size="11" fill="{t["muted"]}" '
        f'text-anchor="end">handshakes / s</text>'
    )

    y = top
    for sig, sig_label in SIGS:
        out.append(
            f'<text x="20" y="{y + row_h - 4}" font-size="13" font-weight="600" '
            f'fill="{t["text"]}">{escape(sig_label)}</text>'
        )
        for (grp, grp_label), color in zip(GROUPS, t["series"][:2], strict=True):
            lo, med, hi = stats_map[(sig, grp)]
            cy = y + 7
            xlo, xmed, xhi = left + lo * sx, left + med * sx, left + hi * sx
            out.append(
                f'<text x="{left - 8}" y="{cy + 4}" font-size="11" fill="{t["muted"]}" '
                f'text-anchor="end">{escape(grp_label)}</text>'
            )
            title = f"{sig_label}, {grp_label}: median {med:.1f} hs/s (min {lo:.1f}, max {hi:.1f})"
            out.append(
                f'<line x1="{xlo:.1f}" y1="{cy}" x2="{xhi:.1f}" y2="{cy}" '
                f'stroke="{color}" stroke-width="3" stroke-linecap="round">'
                f'<title>{escape(title)}</title></line>'
            )
            out.append(
                f'<circle cx="{xmed:.1f}" cy="{cy}" r="5" fill="{color}" stroke="{t["surface"]}" '
                f'stroke-width="1.5"><title>{escape(title)}</title></circle>'
            )
            out.append(
                f'<text x="{xhi + 8:.1f}" y="{cy + 4}" font-size="11" fill="{t["text"]}">'
                f'{med:,.0f}</text>'
            )
            y += row_h
        y += group_gap
    out.append("</svg>")
    return "\n".join(out) + "\n"


def chains_svg(
    chain_results: list[dict[str, Any]],
    theme: str,
    env: dict[str, Any] | None = None,
) -> str:
    t = THEMES[theme]
    colors: tuple[str, ...] = (*t["series"], t["other"])
    by_label = {str(r["label"]): r for r in chain_results}
    rows = [by_label[lbl] for lbl in CHAIN_PLOT_LABELS if lbl in by_label]
    if not rows:
        rows = chain_results

    left, right, top = 210, 78, 96
    row_h = 24
    plot_w = W - left - right
    max_total = max(int(r["handshake"]["bytes_read"]) for r in rows)
    xmax = max(18000, ((max_total + 1999) // 2000) * 2000)
    sx = plot_w / xmax
    rows_h = len(rows) * row_h
    height = top + rows_h + 36

    grp = str(env.get("group", "X25519MLKEM768")) if env else "X25519MLKEM768"
    ver_s = " ".join(str(env["openssl"]).split()[:2]) if env and "openssl" in env else "OpenSSL 3.5"
    subtitle = f"TLS 1.3 with {grp}, {ver_s}. Offline Root CA omitted from wire."
    out = _header(
        W, height, t["surface"],
        "Server bytes sent for TLS 1.3 certificate chains compared against IW10 (14,600 bytes)",
        "Server handshake bytes across certificate chains vs IW10",
        subtitle, t["text"], t["muted"],
    )
    lx = 20
    for name, color in zip(SEGMENTS, colors, strict=True):
        out.append(f'<rect x="{lx}" y="64" width="10" height="10" rx="2" fill="{color}"/>')
        out.append(
            f'<text x="{lx + 15}" y="73" font-size="12" fill="{t["text"]}">{escape(name)}</text>'
        )
        lx += 15 + 7 * len(name) + 22
    axis_y = top + rows_h
    step = 4000 if xmax <= 28000 else 5000
    for v in range(0, xmax + 1, step):
        x = left + v * sx
        out.append(
            f'<line x1="{x:.1f}" y1="{top - 6}" x2="{x:.1f}" y2="{axis_y}" '
            f'stroke="{t["grid"]}" stroke-width="1"/>'
        )
        label = "0" if v == 0 else f"{v // 1000}k"
        out.append(
            f'<text x="{x:.1f}" y="{axis_y + 16}" font-size="11" fill="{t["muted"]}" '
            f'text-anchor="middle">{label}</text>'
        )
    out.append(
        f'<text x="{left + plot_w}" y="{axis_y + 31}" font-size="11" fill="{t["muted"]}" '
        f'text-anchor="end">bytes</text>'
    )
    # IW10 line
    iw_x = left + IW10_BYTES * sx
    out.append(
        f'<line x1="{iw_x:.1f}" y1="{top - 10}" x2="{iw_x:.1f}" y2="{axis_y}" '
        f'stroke="{t["ref"]}" stroke-width="2" stroke-dasharray="5,3"/>'
    )
    out.append(
        f'<text x="{iw_x + 4:.1f}" y="{top - 12}" font-size="10" font-weight="600" '
        f'fill="{t["ref"]}" text-anchor="start">IW10 (14,600 B)</text>'
    )
    y = top + 4
    for r in rows:
        lbl = str(r["label"])
        total = int(r["handshake"]["bytes_read"])
        weight = "600" if total > IW10_BYTES else "400"
        out.append(
            f'<text x="{left - 10}" y="{y + BAR - 2}" font-size="11" font-weight="{weight}" '
            f'fill="{t["text"]}" text-anchor="end">{escape(lbl)}</text>'
        )
        _stacked_bars(out, y, left, sx, segments(r), colors, lbl, total, t["text"])
        y += row_h
    out.append("</svg>")
    return "\n".join(out) + "\n"


def wan_latency_svg(wan_data: dict[str, Any], theme: str) -> str:
    """Render paired WAN latency bars: Transatlantic 100 ms p50 vs Mobile 60 ms/1% p50–p90."""
    t = THEMES[theme]
    rows: list[dict[str, Any]] = list(wan_data["results"])
    env: dict[str, Any] = wan_data.get("environment") or {}

    left, right, top = 236, 118, 102
    bar_h, row_h, group_gap = 12, 16, 12
    plot_w = W - left - right

    # Cap at 400 ms so 1 s TCP RTO tails don't squash the 200 -> 300 ms IW10 cliff;
    # any p90 exceeding xmax is drawn with a clipped right arrow and its exact value.
    xmax = 400
    sx = plot_w / xmax

    group_h = 2 * row_h
    rows_h = len(rows) * group_h + max(0, len(rows) - 1) * group_gap
    height = top + rows_h + 40

    ver_s = " ".join(str(env.get("openssl", "OpenSSL 3.5")).split()[:2])
    subtitle = (
        f"Real kernel TCP over MTU-1500 L3 TUN ({ver_s}, fresh IW10 per trial). "
        "Mobile whisker reaches p90."
    )
    out = _header(
        W, height, t["surface"],
        "TLS 1.3 handshake latency (SYN to Finished) over emulated WAN profiles, "
        "showing the IW10 extra-RTT cliff at 100 ms RTT and p90 tail latency at 60 ms with 1% loss",
        "Handshake time over emulated WAN (SYN to Finished)",
        subtitle, t["text"], t["muted"],
    )

    # Legend
    c_ta, c_mob = t["series"][0], t["series"][1]
    out.append(f'<rect x="20" y="64" width="10" height="10" rx="2" fill="{c_ta}"/>')
    out.append(
        f'<text x="35" y="73" font-size="12" fill="{t["text"]}">'
        "Transatlantic (100 ms, 0% loss) p50</text>"
    )
    out.append(f'<rect x="290" y="64" width="10" height="10" rx="2" fill="{c_mob}"/>')
    out.append(
        f'<text x="305" y="73" font-size="12" fill="{t["text"]}">'
        "Mobile (60 ms, 1% loss) p50 (whisker: p90)</text>"
    )

    axis_y = top + rows_h + 4
    for v in range(0, xmax + 1, 100):
        x = left + v * sx
        out.append(
            f'<line x1="{x:.1f}" y1="{top - 6}" x2="{x:.1f}" y2="{axis_y}" '
            f'stroke="{t["grid"]}" stroke-width="1"/>'
        )
        out.append(
            f'<text x="{x:.1f}" y="{axis_y + 16}" font-size="11" fill="{t["muted"]}" '
            f'text-anchor="middle">{v}</text>'
        )
    out.append(
        f'<text x="{left + plot_w}" y="{axis_y + 31}" font-size="11" fill="{t["muted"]}" '
        f'text-anchor="end">ms (SYN → Finished)</text>'
    )

    # 2 RTT and 3 RTT reference lines for the 100 ms profile.
    for ref_ms, ref_label, ref_color in (
        (200, "2 RTT (200 ms)", t["ref2"]),
        (300, "3 RTT (300 ms)", t["ref"]),
    ):
        rx = left + ref_ms * sx
        out.append(
            f'<line x1="{rx:.1f}" y1="{top - 10}" x2="{rx:.1f}" y2="{axis_y}" '
            f'stroke="{ref_color}" stroke-width="1.5" stroke-dasharray="5,3"/>'
        )
        anchor = "end" if ref_ms == 200 else "start"
        dx = -4 if ref_ms == 200 else 4
        out.append(
            f'<text x="{rx + dx:.1f}" y="{top - 12}" font-size="10" font-weight="600" '
            f'fill="{ref_color}" text-anchor="{anchor}">{escape(ref_label)}</text>'
        )

    y = top + 4
    for r in rows:
        lbl = str(r["label"])
        profs = r["profiles"]
        ta = profs.get("transatlantic_100ms")
        mob = profs.get("mobile_60ms_1pct")
        is_extra = ta is not None and float(ta["median_server_bursts"]) >= 2
        weight = "600" if is_extra else "400"
        out.append(
            f'<text x="{left - 10}" y="{y + row_h + 2}" font-size="11" font-weight="{weight}" '
            f'fill="{t["text"]}" text-anchor="end">{escape(lbl)}</text>'
        )

        if ta is not None:
            p50 = float(ta["p50_ms"])
            bursts = int(ta["median_server_bursts"])
            segs = int(ta["median_server_segs"])
            bw = min(p50, xmax) * sx
            title = (
                f"{lbl} — Transatlantic 100 ms: p50 {p50:.1f} ms "
                f"({segs} segs, {bursts} burst(s))"
            )
            out.append(
                f'<rect x="{left}" y="{y}" width="{bw:.1f}" height="{bar_h}" rx="2" fill="{c_ta}">'
                f'<title>{escape(title)}</title></rect>'
            )
            suffix = f" ({bursts} bursts)" if bursts >= 2 else ""
            out.append(
                f'<text x="{left + bw + 6:.1f}" y="{y + bar_h - 2}" font-size="10" '
                f'fill="{t["text"]}">{p50:.1f} ms{suffix}</text>'
            )

        if mob is not None:
            my = y + row_h
            p50_m = float(mob["p50_ms"])
            p90_m = float(mob["p90_ms"])
            bw_m = min(p50_m, xmax) * sx
            clipped = p90_m > xmax
            xp90 = left + min(p90_m, xmax) * sx
            cy = my + bar_h / 2
            title_m = (
                f"{lbl} — Mobile 60 ms / 1% loss: p50 {p50_m:.1f} ms, p90 {p90_m:.1f} ms"
            )
            out.append(
                f'<rect x="{left}" y="{my}" width="{bw_m:.1f}" height="{bar_h}" rx="2" '
                f'fill="{c_mob}" fill-opacity="0.88"><title>{escape(title_m)}</title></rect>'
            )
            if clipped:
                out.append(
                    f'<line x1="{left + bw_m:.1f}" y1="{cy:.1f}" x2="{xp90 - 5:.1f}" '
                    f'y2="{cy:.1f}" stroke="{t["text"]}" stroke-width="1.5" '
                    f'stroke-dasharray="4,2"><title>{escape(title_m)}</title></line>'
                )
                out.append(
                    f'<polygon points="{xp90:.1f},{cy:.1f} {xp90 - 7:.1f},{cy - 3.5:.1f} '
                    f'{xp90 - 7:.1f},{cy + 3.5:.1f}" fill="{t["ref"]}">'
                    f'<title>{escape(title_m)}</title></polygon>'
                )
                out.append(
                    f'<text x="{xp90 + 6:.1f}" y="{my + bar_h - 2}" font-size="10" '
                    f'font-weight="600" fill="{t["ref"]}">'
                    f'{p50_m:.0f} / {p90_m:,.0f} (RTO)</text>'
                )
            else:
                if xp90 > left + bw_m + 1:
                    out.append(
                        f'<line x1="{left + bw_m:.1f}" y1="{cy:.1f}" x2="{xp90:.1f}" '
                        f'y2="{cy:.1f}" stroke="{t["text"]}" stroke-width="1.5">'
                        f'<title>{escape(title_m)}</title></line>'
                    )
                    out.append(
                        f'<circle cx="{xp90:.1f}" cy="{cy:.1f}" r="3" fill="{c_mob}" '
                        f'stroke="{t["surface"]}" stroke-width="1">'
                        f'<title>{escape(title_m)}</title></circle>'
                    )
                label_x = max(left + bw_m, xp90) + 7
                out.append(
                    f'<text x="{label_x:.1f}" y="{my + bar_h - 2}" font-size="10" '
                    f'fill="{t["muted"]}">{p50_m:.0f} / {p90_m:.0f}</text>'
                )

        y += group_h + group_gap

    out.append("</svg>")
    return "\n".join(out) + "\n"


def stack_comparison_svg(rustls_data: dict[str, Any], theme: str) -> str:
    """Render paired OpenSSL 3.5 vs rustls throughput (median + min–max) with speedup ratios."""
    t = THEMES[theme]
    rows: list[dict[str, Any]] = list(rustls_data["results"])
    env: dict[str, Any] = rustls_data.get("environment") or {}

    left, right, top = 212, 92, 100
    row_h, group_gap = 16, 10
    plot_w = W - left - right

    max_rate = 0.0
    for r in rows:
        max_rate = max(
            max_rate,
            float(r["openssl"]["max_per_second"]),
            float(r["rustls"]["max_per_second"]),
        )
    step = 200 if max_rate <= 1600 else 500
    xmax = max(step, (int(max_rate) // step + 1) * step)
    sx = plot_w / xmax

    group_h = 2 * row_h
    rows_h = len(rows) * group_h + max(0, len(rows) - 1) * group_gap
    height = top + rows_h + 38

    openssl_ver = " ".join(str(env.get("openssl", "OpenSSL 3.5")).split()[:2])
    rustls_ver = str(env.get("rustls", "rustls 0.23"))
    subtitle = (
        f"Same {openssl_ver} s_server, loopback (3 runs × 2 s after warmup). "
        "Bar = median; whisker = min–max."
    )
    out = _header(
        W, height, t["surface"],
        "Throughput comparison between OpenSSL 3.5 and rustls (aws-lc-rs) in handshakes per second",
        "Stack comparison: OpenSSL vs rustls (aws-lc-rs)",
        subtitle, t["text"], t["muted"],
    )

    c_ossl, c_rust = t["series"][0], t["series"][2]
    out.append(f'<rect x="20" y="64" width="10" height="10" rx="2" fill="{c_ossl}"/>')
    out.append(
        f'<text x="35" y="73" font-size="12" fill="{t["text"]}">'
        f"{escape(openssl_ver)} client (s_time)</text>"
    )
    out.append(f'<rect x="225" y="64" width="10" height="10" rx="2" fill="{c_rust}"/>')
    out.append(
        f'<text x="240" y="73" font-size="12" fill="{t["text"]}">'
        f"{escape(rustls_ver)} (aws-lc-rs)</text>"
    )

    axis_y = top + rows_h + 4
    for v in range(0, xmax + 1, step):
        x = left + v * sx
        out.append(
            f'<line x1="{x:.1f}" y1="{top - 6}" x2="{x:.1f}" y2="{axis_y}" '
            f'stroke="{t["grid"]}" stroke-width="1"/>'
        )
        out.append(
            f'<text x="{x:.1f}" y="{axis_y + 16}" font-size="11" fill="{t["muted"]}" '
            f'text-anchor="middle">{v:,}</text>'
        )
    out.append(
        f'<text x="{left + plot_w}" y="{axis_y + 31}" font-size="11" fill="{t["muted"]}" '
        f'text-anchor="end">handshakes / s</text>'
    )

    y = top + 4
    for r in rows:
        lbl = f"{r['signature']} · {r['group']}"
        o, ru = r["openssl"], r["rustls"]
        ratio = float(ru["median_per_second"]) / float(o["median_per_second"])
        out.append(
            f'<text x="{left - 10}" y="{y + row_h + 2}" font-size="11" '
            f'fill="{t["text"]}" text-anchor="end">{escape(lbl)}</text>'
        )
        for idx, (entry, color, stack_name) in enumerate(
            ((o, c_ossl, "OpenSSL"), (ru, c_rust, "rustls"))
        ):
            ry = y + idx * row_h
            lo = float(entry["min_per_second"])
            med = float(entry["median_per_second"])
            hi = float(entry["max_per_second"])
            bw = med * sx
            xlo, xhi = left + lo * sx, left + hi * sx
            cy = ry + 6
            title = f"{lbl} ({stack_name}): {med:.1f} hs/s (min {lo:.1f}, max {hi:.1f})"
            out.append(
                f'<rect x="{left}" y="{ry}" width="{bw:.1f}" height="12" rx="2" fill="{color}">'
                f'<title>{escape(title)}</title></rect>'
            )
            out.append(
                f'<line x1="{xlo:.1f}" y1="{cy}" x2="{xhi:.1f}" y2="{cy}" '
                f'stroke="{t["text"]}" stroke-width="1.5"><title>{escape(title)}</title></line>'
            )
            val_label = f"{med:.0f} ({ratio:.2f}×)" if idx == 1 else f"{med:.0f}"
            out.append(
                f'<text x="{max(left + bw, xhi) + 6:.1f}" y="{ry + 10}" font-size="10" '
                f'font-weight="{"600" if idx == 1 else "400"}" '
                f'fill="{t["text"] if idx == 1 else t["muted"]}">{val_label}</text>'
            )
        y += group_h + group_gap
    out.append("</svg>")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    doc = (__doc__ or "").splitlines()[0]
    ap = argparse.ArgumentParser(prog="python -m pqtls.plot", description=doc)
    ap.add_argument("src", type=Path, help="benchmark results JSON")
    ap.add_argument("outdir", type=Path, help="directory to write SVG charts into")
    ap.add_argument(
        "--chains", type=Path, default=None, help="optional chains JSON from pqtls.chains"
    )
    ap.add_argument(
        "--wan", type=Path, default=None, help="optional WAN JSON from scripts/wan_bench.py"
    )
    ap.add_argument(
        "--rustls",
        type=Path,
        default=None,
        help="optional OpenSSL vs rustls JSON from scripts/compare_rustls.py",
    )
    args = ap.parse_args(argv)

    data = json.loads(args.src.read_text(encoding="utf-8"))
    env = data.get("environment")
    results = {(r["signature"], r["group"]): r for r in data["results"]}
    missing = [(s, g) for s, _ in SIGS for g, _ in GROUPS if (s, g) not in results]
    if missing:
        raise SystemExit(f"results file lacks {missing}")

    args.outdir.mkdir(parents=True, exist_ok=True)
    has_runs = any(results[(s, g)].get("runs") for s, _ in SIGS for g, _ in GROUPS)
    for theme in THEMES:
        for name, content in (
            (f"server-bytes-{theme}.svg", svg(results, theme, env=env)),
            (f"client-bytes-{theme}.svg", client_svg(results, theme, env=env)),
        ):
            path = args.outdir / name
            path.write_text(content, encoding="utf-8")
            print(f"wrote {path}")
        if has_runs:
            path = args.outdir / f"throughput-{theme}.svg"
            path.write_text(throughput_svg(results, theme, env=env), encoding="utf-8")
            print(f"wrote {path}")

    if args.chains is not None:
        cdata = json.loads(args.chains.read_text(encoding="utf-8"))
        cenv = cdata.get("environment")
        crows = cdata["results"]
        for theme in THEMES:
            path = args.outdir / f"chain-bytes-{theme}.svg"
            path.write_text(chains_svg(crows, theme, env=cenv), encoding="utf-8")
            print(f"wrote {path}")

    if args.wan is not None:
        wdata = json.loads(args.wan.read_text(encoding="utf-8"))
        for theme in THEMES:
            path = args.outdir / f"wan-latency-{theme}.svg"
            path.write_text(wan_latency_svg(wdata, theme), encoding="utf-8")
            print(f"wrote {path}")

    if args.rustls is not None:
        rdata = json.loads(args.rustls.read_text(encoding="utf-8"))
        for theme in THEMES:
            path = args.outdir / f"stack-comparison-{theme}.svg"
            path.write_text(stack_comparison_svg(rdata, theme), encoding="utf-8")
            print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
