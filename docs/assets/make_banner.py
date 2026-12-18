"""Render the razorwire banner (1280x640 GitHub social-preview size, saved at 2x).

    python docs/assets/make_banner.py   # needs: pip install cairosvg

The findings shown are real output from scanning tests/fixtures/vulnerable; the benchmark
numbers come from benchmark/issueblot.py (see the README).
"""

from pathlib import Path

import cairosvg

W, H = 1280, 640
BG, INK, MUTED, GRID, CARD = "#0B111F", "#E9EDF5", "#8B95AA", "#19212F", "#111A2C"
CRIT, HIGH, MED, TEAL = "#F87171", "#FB923C", "#F5B942", "#2DD4BF"
OUT = Path(__file__).parent
MONO, SANS = "DejaVu Sans Mono", "Inter"

FINDINGS = [
    (CRIT, "CRITICAL", "RW101", "sql-injection", "AccountController.cs:22"),
    (CRIT, "CRITICAL", "RW103", "command-injection", "AccountController.cs:36"),
    (CRIT, "CRITICAL", "RW301", "insecure-deserializer", "AccountController.cs:61"),
    (HIGH, "HIGH", "RW130", "ssrf", "AccountController.cs:55"),
    (MED, "MEDIUM", "RW201", "razor-raw-html", "Index.cshtml:3"),
    (MED, "MEDIUM", "RW510", "csrf-missing", "AccountController.cs:34"),
    (MED, "MEDIUM", "RW601", "debug-compilation", "Web.config:7"),
]

s: list[str] = []
a = s.append
a(f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">')
a(
    '<defs><radialGradient id="g" cx="74%" cy="46%" r="62%"><stop offset="0" stop-color="#16263B"/>'
    f'<stop offset="1" stop-color="{BG}"/></radialGradient></defs>'
)
a(f'<rect width="{W}" height="{H}" fill="url(#g)"/>')
for x in range(20, W, 32):
    for y in range(20, H, 32):
        a(f'<circle cx="{x}" cy="{y}" r="1" fill="{GRID}"/>')

# ---- mark: razor-wire coil inside a shield
mx, my = 80, 130
a(
    f'<g transform="translate({mx},{my})" fill="none" stroke-linecap="round" stroke-linejoin="round">'
    f'<path d="M40 0 L78 12 V40 C78 62 62 76 40 84 C18 76 2 62 2 40 V12 Z" stroke="{INK}" stroke-width="5"/>'
    f'<path d="M12 42 C20 26 30 26 34 42 C38 58 48 58 52 42 C56 26 66 26 70 42" stroke="{TEAL}" stroke-width="4"/>'
    f'<path d="M23 31 l-5 -7 M41 53 l5 7 M59 31 l-5 -7" stroke="{TEAL}" stroke-width="3"/></g>'
)
a(
    f'<text x="80" y="{my + 166}" font-family="Inter Display" font-weight="800" font-size="84" fill="{INK}" '
    f'letter-spacing="-2">razorwire</text>'
)
a(f'<text x="80" y="{my + 214}" font-family="{SANS}" font-weight="500" font-size="27" fill="{MUTED}">Security scanner for ASP.NET.</text>')
a(
    f'<text x="80" y="{my + 248}" font-family="{SANS}" font-weight="500" font-size="27" fill="{MUTED}">'
    f"No build. No SDK. Just point it at the code.</text>"
)
chips = ["Taint tracking", "OWASP Top 10:2025", "SARIF for GitHub", "MVC · Core · Web Forms · WCF"]
x, y = 80, my + 310
for c in chips:
    w = len(c) * 9.3 + 32
    if x + w > 620:
        x, y = 80, y + 46
    a(f'<rect x="{x}" y="{y - 24}" width="{w}" height="34" rx="17" fill="{CARD}" stroke="#27324A"/>')
    a(f'<text x="{x + 15}" y="{y - 1}" font-family="{SANS}" font-weight="600" font-size="16" fill="#C9D1E3">{c}</text>')
    x += w + 10

# ---- right: terminal with findings
cx, cy, cw, ch = 660, 64, 560, 512
a(f'<rect x="{cx}" y="{cy}" width="{cw}" height="{ch}" rx="16" fill="{CARD}" stroke="#25304A"/>')
for i, col in enumerate(("#F87171", "#F5B942", "#4ADE80")):
    a(f'<circle cx="{cx + 26 + i * 20}" cy="{cy + 26}" r="6" fill="{col}" opacity="0.8"/>')
a(
    f'<text x="{cx + 26}" y="{cy + 66}" font-family="{MONO}" font-size="15" fill="{TEAL}">$ '
    f'<tspan fill="{INK}">razorwire scan ./src -f sarif</tspan></text>'
)
yy = cy + 104
for col, sev, rid, name, loc in FINDINGS:
    a(f'<rect x="{cx + 26}" y="{yy - 15}" width="84" height="22" rx="5" fill="{col}" opacity="0.16"/>')
    a(f'<text x="{cx + 68}" y="{yy}" text-anchor="middle" font-family="{MONO}" font-weight="700" font-size="12" fill="{col}">{sev}</text>')
    a(f'<text x="{cx + 124}" y="{yy}" font-family="{MONO}" font-size="14" fill="{INK}">{rid}</text>')
    a(f'<text x="{cx + 184}" y="{yy}" font-family="{MONO}" font-size="14" fill="#C9D1E3">{name}</text>')
    a(f'<text x="{cx + 184}" y="{yy + 20}" font-family="{MONO}" font-size="12" fill="{MUTED}">{loc}</text>')
    yy += 46
a(f'<line x1="{cx + 26}" y1="{yy - 8}" x2="{cx + cw - 26}" y2="{yy - 8}" stroke="#25304A"/>')
stats = [("78%", "IssueBlot.NET recall"), ("100%", "6,680 bulk injections"), ("0 / 5", "safe look-alikes flagged")]
for i, (big, small) in enumerate(stats):
    sx = cx + 26 + i * 178
    a(f'<text x="{sx}" y="{yy + 30}" font-family="Inter Display" font-weight="800" font-size="28" fill="{INK}">{big}</text>')
    a(f'<text x="{sx}" y="{yy + 52}" font-family="{SANS}" font-size="13" fill="{MUTED}">{small}</text>')
a("</svg>")

svg = "\n".join(s)
(OUT / "razorwire-banner.svg").write_text(svg)
cairosvg.svg2png(bytestring=svg.encode(), write_to=str(OUT / "razorwire-banner.png"), output_width=W * 2, output_height=H * 2)
print("wrote", OUT / "razorwire-banner.png")
