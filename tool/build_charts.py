"""Renders the reference charts for cnsa 0.2.0 as HTML with inline SVG.

Every number is typed here once and drawn deterministically, so the PNG
files can be given to an image model as a reference whose values must not
change.

    python3 tool/build_charts.py

writes <name>-light.html and <name>-dark.html into doc/images. Turn each
one into a PNG with a headless browser, 1600 x 900 at scale factor 2, for
example:

    chrome --headless=new --hide-scrollbars --force-device-scale-factor=2 \\
        --window-size=1600,900 --screenshot=doc/images/speed-light.png \\
        doc/images/speed-light.html

The HTML files are intermediate and are not committed.
"""

import math
import os
from html import escape

OUT = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "doc", "images"
)
W, H = 1600, 900
LEFT, RIGHT = 64, 1536

THEMES = {
    "light": {
        "surface": "#ffffff",
        "text": "#191919",
        "muted": "#666666",
        "grid": "#e4e4e4",
        "tile": "#f5f5f5",
        "band": "#257de0",
        "s1": "#257de0",
        "s2": "#f47230",
        "s3": "#00b894",
    },
    "dark": {
        "surface": "#191919",
        "text": "#efefef",
        "muted": "#9c9c9c",
        "grid": "#343434",
        "tile": "#242424",
        "band": "#338ced",
        "s1": "#338ced",
        "s2": "#e76624",
        "s3": "#00a888",
    },
}

SANS = "Inter, 'SF Pro Text', -apple-system, 'Helvetica Neue', Arial, sans-serif"
MONO = "'JetBrains Mono', 'SF Mono', Menlo, monospace"

METHOD = (
    "Apple M2 Max · macOS 27.2.1 · Dart 3.12.0, compiled ahead of time · "
    "2026-12-03 · cnsa 0.2.0"
)
SOURCE = "github.com/EduardoYamauchi/cnsa"


def text(x, y, content, size=15, fill="text", weight=400, anchor="start", mono=False):
    family = MONO if mono else SANS
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" font-weight="{weight}" '
        f'fill="var(--{fill})" text-anchor="{anchor}" font-family="{family}">'
        f"{escape(content)}</text>"
    )


def frame(title, subtitle, body, footer_left, footer_right=SOURCE):
    parts = [
        text(LEFT, 84, title, 34, weight=700),
        text(LEFT, 120, subtitle, 18, fill="muted"),
        text(RIGHT, 84, "cnsa 0.2.0", 16, fill="muted", anchor="end", mono=True),
        body,
        f'<line x1="{LEFT}" y1="846" x2="{RIGHT}" y2="846" stroke="var(--grid)" stroke-width="1"/>',
        text(LEFT, 874, footer_left, 13.5, fill="muted"),
        text(RIGHT, 874, footer_right, 13.5, fill="muted", anchor="end", mono=True),
    ]
    return "\n".join(parts)


def page(theme, svg):
    variables = "".join(f"--{k}:{v};" for k, v in THEMES[theme].items())
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><style>
html,body{{margin:0;background:{THEMES[theme]['surface']};}}
svg{{display:block;{variables}font-variant-numeric:tabular-nums;}}
</style></head><body>
<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">
<rect width="{W}" height="{H}" fill="var(--surface)"/>
{svg}
</svg></body></html>"""


def legend(items, y=160):
    out, x = [], LEFT
    for color, label in items:
        out.append(f'<circle cx="{x + 7}" cy="{y - 5}" r="7" fill="var(--{color})"/>')
        out.append(text(x + 22, y, label, 15))
        x += 22 + len(label) * 7.9 + 34
    return "\n".join(out), x


def log_axis(x0, x1, lo, hi, ticks, y_top, y_bottom, fmt, label):
    span = math.log10(hi) - math.log10(lo)

    def scale(value):
        return x0 + (math.log10(value) - math.log10(lo)) / span * (x1 - x0)

    out = []
    for tick in ticks:
        x = scale(tick)
        out.append(
            f'<line x1="{x:.1f}" y1="{y_top}" x2="{x:.1f}" y2="{y_bottom}" '
            f'stroke="var(--grid)" stroke-width="1"/>'
        )
        out.append(text(x, y_bottom + 22, fmt(tick), 13.5, fill="muted", anchor="middle"))
    out.append(text(x1, y_bottom + 22, label, 13.5, fill="muted", anchor="end") if label else "")
    return scale, "\n".join(out)


def dot_rows(groups, scale, y_top, row_h, gap, label_x, value_fmt):
    """groups: [(group name, [(label, color, median, low, high)])]."""
    out, y = [], y_top
    for name, rows in groups:
        middle = y + row_h * len(rows) / 2
        out.append(text(LEFT, middle + 5, name, 16, weight=650))
        for label, color, median, low, high in rows:
            cy = y + row_h / 2
            out.append(text(label_x, cy + 5, label, 14.5, fill="muted", anchor="end"))
            if low is not None:
                xl, xh = scale(low), scale(high)
                out.append(
                    f'<line x1="{xl:.1f}" y1="{cy}" x2="{xh:.1f}" y2="{cy}" '
                    f'stroke="var(--{color})" stroke-width="2"/>'
                )
                for x in (xl, xh):
                    out.append(
                        f'<line x1="{x:.1f}" y1="{cy - 6}" x2="{x:.1f}" y2="{cy + 6}" '
                        f'stroke="var(--{color})" stroke-width="2"/>'
                    )
            cx = scale(median)
            out.append(
                f'<circle cx="{cx:.1f}" cy="{cy}" r="7" fill="var(--{color})" '
                f'stroke="var(--surface)" stroke-width="2"/>'
            )
            end = max(cx, scale(high) if high is not None else cx)
            out.append(text(end + 14, cy + 5, value_fmt(median), 14.5, weight=600))
            y += row_h
        y += gap
    return "\n".join(out), y - gap


# --------------------------------------------------------------------------
# 1. Speed. Milliseconds: median, 5th percentile, 95th percentile.

SPEED = [
    ("Key generation", [
        ("ML-KEM-1024", "s1", 0.515, 0.494, 0.536),
        ("P-384", "s2", 9.42, 9.08, 9.59),
        ("RSA-3072", "s3", 325.0, 203.0, 1040.0),
    ]),
    ("Key establishment, sender", [
        ("ML-KEM-1024 encapsulate", "s1", 0.526, 0.522, 0.542),
        ("ECDH P-384", "s2", 9.65, 9.21, 9.83),
        ("RSA-3072 OAEP encrypt", "s3", 0.319, 0.301, 0.340),
    ]),
    ("Key establishment, receiver", [
        ("ML-KEM-1024 decapsulate", "s1", 0.627, 0.622, 0.643),
        ("ECDH P-384", "s2", 9.65, 9.21, 9.83),
        ("RSA-3072 OAEP decrypt", "s3", 4.20, 4.01, 4.24),
    ]),
    ("Sign", [
        ("ML-DSA-87", "s1", 3.71, 2.64, 7.22),
        ("ECDSA P-384", "s2", 9.64, 9.25, 10.05),
        ("RSA-3072", "s3", 4.18, 4.15, 4.37),
    ]),
    ("Verify", [
        ("ML-DSA-87", "s1", 2.32, 2.22, 2.38),
        ("ECDSA P-384", "s2", 14.70, 14.57, 14.79),
        ("RSA-3072", "s3", 0.287, 0.282, 0.305),
    ]),
]


def ms(value):
    if value >= 100:
        return f"{value:.0f} ms"
    if value >= 10:
        return f"{value:.1f} ms"
    return f"{value:.2f} ms"


def speed():
    top, row_h, gap = 190, 32, 22
    bottom = top + 15 * row_h + 4 * gap
    scale, axis = log_axis(
        560, 1400, 0.1, 3000, [0.1, 1, 10, 100, 1000], top - 8, bottom + 8,
        lambda t: f"{t:g} ms", "",
    )
    rows, _ = dot_rows(SPEED, scale, top, row_h, gap, 540, ms)
    key, x = legend([
        ("s1", "CNSA 2.0, package cnsa"),
        ("s2", "CNSA 1.0, P-384, pointycastle"),
        ("s3", "CNSA 1.0, RSA-3072, pointycastle"),
    ])
    note = text(RIGHT, 160, "dot: median · bar: 5th to 95th percentile · log scale · lower is better", 14, fill="muted", anchor="end")
    return frame(
        "Time per operation",
        "CNSA 2.0 next to the classical algorithms it replaces. Pure Dart on both sides, same machine, same compiler.",
        "\n".join([key, note, axis, rows]),
        METHOD + " · pointycastle 4.0.0 · each operation timed call by call for about 1 s",
    )


# --------------------------------------------------------------------------
# 2. Sizes, in bytes. Raw encodings without ASN.1 wrapping.

SIZES = [
    ("Key establishment: public key", [
        ("ML-KEM-1024", "s1", 1568, None, None),
        ("ECDH P-384", "s2", 97, None, None),
        ("RSA-3072", "s3", 384, None, None),
    ]),
    ("Key establishment: ciphertext", [
        ("ML-KEM-1024", "s1", 1568, None, None),
        ("ECDH P-384 key share", "s2", 97, None, None),
        ("RSA-3072 OAEP", "s3", 384, None, None),
    ]),
    ("Signatures: public key", [
        ("ML-DSA-87", "s1", 2592, None, None),
        ("ECDSA P-384", "s2", 97, None, None),
        ("RSA-3072", "s3", 384, None, None),
    ]),
    ("Signatures: signature", [
        ("ML-DSA-87", "s1", 4627, None, None),
        ("ECDSA P-384", "s2", 96, None, None),
        ("RSA-3072", "s3", 384, None, None),
    ]),
]


def sizes():
    top, row_h, gap = 196, 38, 30
    bottom = top + 12 * row_h + 3 * gap
    ticks = [32, 64, 128, 256, 512, 1024, 2048, 4096, 8192]
    scale, axis = log_axis(
        600, 1400, 32, 8192, ticks, top - 8, bottom + 8, lambda t: f"{t:,}", "",
    )
    rows, _ = dot_rows(SIZES, scale, top, row_h, gap, 580, lambda v: f"{v:,} bytes")
    key, _ = legend([
        ("s1", "CNSA 2.0: ML-KEM-1024, ML-DSA-87"),
        ("s2", "CNSA 1.0: P-384"),
        ("s3", "CNSA 1.0: RSA-3072"),
    ])
    note = text(RIGHT, 160, "bytes · log scale · smaller is better", 14, fill="muted", anchor="end")
    return frame(
        "Bytes on the wire",
        "The price of quantum resistance: keys and signatures are 4 to 48 times larger than the classical ones.",
        "\n".join([key, note, axis, rows]),
        "Sizes from FIPS 203 and FIPS 204. Classical sizes are raw encodings: uncompressed P-384 point, r and s, RSA modulus length.",
    )


# --------------------------------------------------------------------------
# 3. Timing check. |t| of three runs per case.

TIMING = [
    ("ML-KEM-1024 decapsulate", "valid against tampered ciphertext", "secret", [0.05, 0.40, 0.81]),
    ("ML-KEM-1024 decryption", "one fixed key against random keys", "secret", [1.59, 0.33, 0.68]),
    ("ML-KEM reduction modulo q", "zero against random", "secret", [0.67, 0.53, 1.25]),
    ("ML-KEM forward NTT", "small against uniform coefficients", "secret", [1.54, 0.51, 0.56]),
    ("ML-DSA reduction modulo q", "zero against random products", "secret", [1.27, 0.01, 0.30]),
    ("ML-DSA high and low bits", "zero against random residues", "secret", [0.44, 0.81, 0.86]),
    ("ML-DSA forward NTT", "small against uniform coefficients", "secret", [0.69, 0.99, 0.42]),
    ("AES-256 encryption", "zero against random blocks", "secret", [1.27, 0.00, 0.56]),
    ("AES-256 key expansion", "zero against random keys", "secret", [2.79, 1.16, 0.97]),
    ("GHASH multiplication", "zero against random blocks", "secret", [1.37, 2.10, 0.42]),
    ("Tag comparison", "first byte wrong against last byte wrong", "secret", [1.50, 0.06, 1.01]),
    ("Control: comparison with early exit", "same classes as the row above", "control", [1782.93, 2114.22, 1968.25]),
]


def timing():
    top, row_h = 196, 46
    bottom = top + len(TIMING) * row_h
    scale, axis = log_axis(
        520, 1150, 0.01, 10000, [0.01, 0.1, 1, 10, 100, 1000, 10000],
        top - 8, bottom + 8, lambda t: "0.01 or less" if t == 0.01 else f"{t:g}", "",
    )
    out = []
    x_threshold = scale(4.5)
    out.append(
        f'<rect x="{scale(0.01):.1f}" y="{top - 8}" width="{x_threshold - scale(0.01):.1f}" '
        f'height="{bottom - top + 16}" fill="var(--band)" opacity="0.08"/>'
    )
    out.append(axis)
    out.append(
        f'<line x1="{x_threshold:.1f}" y1="{top - 8}" x2="{x_threshold:.1f}" y2="{bottom + 8}" '
        f'stroke="var(--text)" stroke-width="1.5" stroke-dasharray="5 4"/>'
    )
    out.append(text(x_threshold + 8, top + 6, "threshold |t| = 4.5", 13.5))
    out.append(text(scale(0.01) + 10, top + 6, "classes cannot be told apart", 13.5, fill="muted"))
    y = top
    for name, classes, kind, values in TIMING:
        cy = y + row_h / 2
        out.append(text(LEFT, cy - 2, name, 15.5, weight=650))
        out.append(text(LEFT, cy + 16, classes, 13, fill="muted"))
        color = "s1" if kind == "secret" else "s2"
        for value in values:
            out.append(
                f'<circle cx="{scale(max(value, 0.01)):.1f}" cy="{cy}" r="6.5" fill="var(--{color})" '
                f'fill-opacity="0.8" stroke="var(--surface)" stroke-width="1.5"/>'
            )
        worst = max(values)
        verdict = (
            f"max |t| {worst:.2f} · no difference found"
            if kind == "secret"
            else f"max |t| {worst:,.0f} · flagged, as it must be"
        )
        out.append(text(1180, cy + 5, verdict, 14, weight=600 if kind == "control" else 400))
        y += row_h
    key, _ = legend([
        ("s1", "classes differ only in secret data"),
        ("s2", "control with a real leak"),
    ])
    note = text(RIGHT, 160, "each dot is one run · |t| of Welch's t-test · log scale", 14, fill="muted", anchor="end")
    return frame(
        "Does the running time depend on a secret?",
        "A statistical timing test in the style of dudect. Three runs per case. The control proves the test can see a leak.",
        "\n".join([key, note] + out),
        METHOD + " · tool/timing_check.dart · one processor, one compiler: evidence, not proof",
    )


# --------------------------------------------------------------------------
# 4. Evidence card.

TILES = [
    ("1,422", "NIST ACVP cases pass"),
    ("1,052", "Wycheproof cases pass"),
    ("99.8%", "line coverage, enforced in CI"),
    ("0", "runtime dependencies"),
]

CHECKED = [
    "OpenSSL 3.6 interoperability in both directions, key files included",
    "Timing measured on 11 secret-dependent operations",
    "Same bytes on Dart VM, JavaScript, WebAssembly, iOS simulator, Android emulator",
    "No division and no table index on secrets, enforced by tests",
    "Releases published from CI with OIDC and a manual approval",
    "Public risk register, 13 risks tracked",
]

NOT_YET = [
    "Independent security audit",
    "FIPS 140-3 validation",
    "Release build on a physical phone",
    "Timing on other processors, the JIT and browsers",
    "Second maintainer",
]


def evidence():
    out = []
    tile_w, tile_gap, tile_y, tile_h = 350, 24, 164, 168
    for i, (number, label) in enumerate(TILES):
        x = LEFT + i * (tile_w + tile_gap)
        out.append(
            f'<rect x="{x}" y="{tile_y}" width="{tile_w}" height="{tile_h}" rx="10" fill="var(--tile)"/>'
        )
        out.append(text(x + 28, tile_y + 88, number, 62, weight=700))
        out.append(text(x + 28, tile_y + 130, label, 17, fill="muted"))

    col_y = 396
    columns = [
        (LEFT, "Checked", CHECKED, True),
        (LEFT + 2 * (tile_w + tile_gap), "Not yet", NOT_YET, False),
    ]
    for x, heading, items, done in columns:
        out.append(text(x, col_y, heading, 22, weight=700))
        out.append(
            f'<line x1="{x}" y1="{col_y + 16}" x2="{x + 2 * tile_w + tile_gap - 24}" y2="{col_y + 16}" '
            f'stroke="var(--grid)" stroke-width="1"/>'
        )
        y = col_y + 58
        for item in items:
            if done:
                out.append(
                    f'<circle cx="{x + 12}" cy="{y - 6}" r="12" fill="var(--s1)"/>'
                    f'<path d="M{x + 6} {y - 6} l4.5 4.5 l8 -9" fill="none" stroke="var(--surface)" '
                    f'stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>'
                )
            else:
                out.append(
                    f'<circle cx="{x + 12}" cy="{y - 6}" r="11" fill="none" stroke="var(--muted)" '
                    f'stroke-width="2" stroke-dasharray="4 3"/>'
                )
            out.append(text(x + 40, y, item, 17.5, fill="text" if done else "muted"))
            y += 58
    return frame(
        "What is verified, and what is not",
        "A pure Dart implementation of CNSA 2.0: ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384, SHA-512, LMS verification.",
        "\n".join(out),
        "cnsa 0.2.0 · 2026-12-03 · evidence links in the README · not audited, not FIPS 140-3 validated",
    )


CHARTS = {"speed": speed, "sizes": sizes, "timing": timing, "evidence": evidence}

if __name__ == "__main__":
    for name, build in CHARTS.items():
        svg = build()
        for theme in THEMES:
            path = os.path.join(OUT, f"{name}-{theme}.html")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(page(theme, svg))
            print(path)
