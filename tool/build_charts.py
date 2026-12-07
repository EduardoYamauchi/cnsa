"""Renders the reference charts of the README as HTML with inline SVG.

Every number is typed here once and drawn deterministically, so the PNG
files can be given to an image model as a reference whose values must not
change.

    python3 tool/build_charts.py

writes <name>-dark.html into doc/images. Turn each
one into a PNG with a headless browser, 1600 x 900 at scale factor 2, for
example:

    chrome --headless=new --hide-scrollbars --force-device-scale-factor=2 \\
        --window-size=1600,900 --screenshot=doc/images/speed-dark.png \\
        doc/images/speed-dark.html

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

MACHINE = "Apple M2 Max · macOS 27.2.1 · Dart 3.12.0, compiled ahead of time · 2026-12-07"

# Every chart holds the numbers of this release. Before a release tag all
# four are measured and drawn again for the version being tagged.
RELEASE = "cnsa 1.4.0"
CURRENT = RELEASE
EVIDENCE_VERSION = RELEASE
METHOD = f"{MACHINE} · {RELEASE}"
SOURCE = "github.com/EduardoYamauchi/cnsa"


def text(x, y, content, size=15, fill="text", weight=400, anchor="start", mono=False):
    family = MONO if mono else SANS
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" font-weight="{weight}" '
        f'fill="var(--{fill})" text-anchor="{anchor}" font-family="{family}">'
        f"{escape(content)}</text>"
    )


def frame(title, subtitle, body, footer_left, footer_right=SOURCE, version=RELEASE):
    parts = [
        text(LEFT, 84, title, 34, weight=700),
        text(LEFT, 120, subtitle, 18, fill="muted"),
        text(RIGHT, 84, version, 16, fill="muted", anchor="end", mono=True),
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
        ("ML-KEM-1024", "s1", 0.475, 0.474, 0.499),
        ("P-384", "s2", 8.69, 8.59, 8.88),
        ("RSA-3072", "s3", 588.0, 230.0, 1249.0),
    ]),
    ("Key establishment, sender", [
        ("ML-KEM-1024 encapsulate", "s1", 0.486, 0.485, 0.554),
        ("ECDH P-384", "s2", 9.05, 9.01, 9.13),
        ("RSA-3072 OAEP encrypt", "s3", 0.298, 0.294, 0.317),
    ]),
    ("Key establishment, receiver", [
        ("ML-KEM-1024 decapsulate", "s1", 0.580, 0.579, 0.664),
        ("ECDH P-384", "s2", 9.05, 9.01, 9.13),
        ("RSA-3072 OAEP decrypt", "s3", 3.82, 3.80, 3.99),
    ]),
    ("Sign", [
        ("ML-DSA-87", "s1", 3.52, 2.52, 7.45),
        ("ECDSA P-384", "s2", 8.84, 8.74, 8.98),
        ("RSA-3072", "s3", 3.78, 3.76, 3.82),
    ]),
    ("Verify", [
        ("ML-DSA-87", "s1", 2.16, 2.16, 2.20),
        ("ECDSA P-384", "s2", 13.46, 13.42, 13.60),
        ("RSA-3072", "s3", 0.265, 0.262, 0.281),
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
# 3. Timing check. |t| of ten runs per case. A row that groups several
# cases lists the ten runs of each one after the other.

TIMING = [
    ("ML-KEM-1024 decapsulate", "valid against tampered ciphertext", "secret", [1.62, 1.38, 0.92, 0.72, 0.40, 0.13, 0.01, 0.51, 0.37, 1.39]),
    ("ML-KEM-1024 decryption", "one fixed key against random keys", "secret", [1.25, 1.95, 0.27, 0.44, 0.25, 1.02, 1.06, 1.45, 0.83, 1.72]),
    ("ML-KEM-1024 encryption", "secret noise seed and secret message, fixed against random", "secret", [0.37, 1.14, 1.59, 1.11, 0.36, 0.16, 0.67, 0.27, 1.10, 0.60, 0.94, 1.45, 0.61, 1.15, 0.98, 0.69, 1.02, 1.24, 0.19, 0.20]),
    ("ML-KEM and ML-DSA arithmetic", "reduction, NTT and rounding, zero or small against random", "secret", [20.49, 1.06, 1.58, 0.41, 0.71, 0.69, 2.20, 0.68, 1.65, 0.49, 2.29, 0.47, 2.18, 1.40, 1.05, 0.23, 0.61, 0.61, 1.29, 0.40, 0.99, 0.15, 1.39, 0.78, 1.62, 0.47, 0.66, 1.43, 0.69, 1.76, 2.50, 0.30, 1.10, 0.34, 0.41, 2.07, 1.02, 0.42, 0.64, 0.57, 0.73, 2.89, 2.50, 0.21, 1.40, 1.19, 0.57, 0.68, 1.20, 1.36]),
    ("ML-DSA-87 public key from the secrets", "one fixed key against random keys", "secret", [1.42, 0.21, 0.85, 0.75, 0.59, 1.60, 1.33, 1.20, 0.26, 2.26]),
    ("ML-DSA-87 signing attempt", "secret key and secret mask, fixed against random", "secret", [0.89, 2.41, 0.59, 1.01, 0.43, 1.71, 1.45, 1.33, 0.09, 0.66, 1.08, 0.81, 2.19, 0.01, 0.49, 0.23, 0.29, 0.32, 2.17, 0.65]),
    ("SHA-512 and SHAKE256", "zero against random data", "secret", [1.69, 0.57, 0.16, 1.19, 0.12, 0.32, 0.34, 0.03, 1.52, 0.21, 0.41, 0.32, 0.45, 0.45, 0.68, 0.13, 1.79, 0.77, 0.68, 1.01]),
    ("PEM private key", "decoding and encoding, zero against random keys", "secret", [0.51, 0.10, 0.51, 0.24, 0.92, 0.36, 0.15, 0.07, 1.15, 1.09, 0.55, 2.21, 2.84, 0.29, 0.30, 0.69, 0.76, 0.88, 0.57, 1.00]),
    ("AES-256 encryption and key expansion", "zero against random", "secret", [1.71, 0.54, 0.42, 2.00, 0.87, 0.11, 2.26, 1.39, 1.68, 0.45, 0.11, 0.97, 1.12, 0.53, 0.46, 2.98, 0.25, 1.29, 0.98, 1.29]),
    ("GHASH multiplication", "zero against random blocks", "secret", [1.29, 1.06, 0.54, 0.44, 0.54, 1.02, 0.03, 0.45, 0.40, 0.45]),
    ("HMAC-SHA-384 and HKDF-SHA-384", "zero against random key or secret", "secret", [1.33, 0.38, 0.53, 1.00, 0.61, 0.11, 1.22, 0.16, 0.31, 1.13, 0.64, 0.14, 0.72, 0.34, 0.97, 1.73, 0.61, 0.22, 0.98, 0.80]),
    ("Tag comparison", "first byte wrong against last byte wrong", "secret", [1.86, 0.70, 0.88, 0.12, 1.87, 0.02, 1.65, 0.60, 2.13, 0.17]),
    ("ML-DSA-87 sampling of the secret vectors", "one fixed seed against random seeds", "design", [32.93, 221.33, 122.44, 7.12, 57.95, 136.09, 55.87, 39.69, 89.16, 94.01]),
    ("Control: comparison with early exit", "same classes as tag comparison", "control", [90718.04, 48865.22, 3344.59, 5154.22, 3067.14, 2955.08, 2433.92, 2441.35, 2527.39, 2418.97]),
]


def timing():
    top, row_h = 196, 41
    bottom = top + len(TIMING) * row_h
    scale, axis = log_axis(
        520, 1150, 0.01, 100000, [0.01, 0.1, 1, 10, 100, 1000, 10000, 100000],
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
        color = {"secret": "s1", "control": "s2", "design": "s3"}[kind]
        for value in values:
            out.append(
                f'<circle cx="{scale(max(value, 0.01)):.1f}" cy="{cy}" r="6.5" fill="var(--{color})" '
                f'fill-opacity="0.8" stroke="var(--surface)" stroke-width="1.5"/>'
            )
        worst = max(values)
        above = sum(value >= 4.5 for value in values)
        verdict = {
            "secret": f"max |t| {worst:.2f} · "
            + (f"{above} of {len(values)} above 4.5" if above else "no difference found"),
            "design": f"max |t| {worst:.1f} · varies, as FIPS 204 specifies",
            "control": f"max |t| {worst:,.0f} · flagged, as it must be",
        }[kind]
        out.append(text(1180, cy + 5, verdict, 14, weight=600 if kind == "control" or (kind == "secret" and above) else 400))
        y += row_h
    key, _ = legend([
        ("s1", "classes differ only in secret data"),
        ("s3", "rejection loop of the standard"),
        ("s2", "control with a real leak"),
    ])
    note = text(RIGHT, 160, "each dot is one run of one case · |t| of Welch's t-test · log scale", 14, fill="muted", anchor="end")
    return frame(
        "Does the running time depend on a secret?",
        "A statistical timing test in the style of dudect. Ten runs of 22 secret-dependent cases, one loop the standard makes variable, one control.",
        "\n".join([key, note] + out),
        f"{MACHINE} · {CURRENT} · tool/timing_check.dart · one processor, one compiler: evidence, not proof",
        version=CURRENT,
    )


# --------------------------------------------------------------------------
# 4. Evidence card.

TILES = [
    ("1,422", "NIST ACVP cases pass"),
    ("1,566", "Wycheproof cases pass"),
    ("99.8%", "line coverage, enforced in CI"),
    ("0", "runtime dependencies"),
]

CHECKED = [
    "OpenSSL 3.6 interoperability in both directions, key files included",
    "Timing measured on 22 secret-dependent operations, on one machine",
    "Decoders fuzzed with 40,000 damaged inputs on every commit",
    "Same bytes on Dart VM, JavaScript, WebAssembly, iOS simulator, Android emulator",
    "No division and no table index on secrets, enforced by tests",
    "Releases published from CI with OIDC and a manual approval",
    "Public risk register, 17 risks tracked",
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
        "A pure Dart implementation of CNSA 2.0: ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384, SHA-512, HMAC, HKDF, LMS verification.",
        "\n".join(out),
        f"{EVIDENCE_VERSION} · 2026-12-07 · evidence links in the README · not audited, not FIPS 140-3 validated",
        version=EVIDENCE_VERSION,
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
