"""Outlines of the letters and icons in the film, as polygons: writes shapes.txt.

    npm install @fontsource/inter @fontsource/jetbrains-mono simple-icons @phosphor-icons/core
    pip install fonttools brotli skia-pathops
    python shapes.py path/to/node_modules

One line per outline: `o` is an outside, `h` a hole in the outline before it.
"""

import math
import pathlib
import re
import sys

import pathops
from fontTools.ttLib import TTFont
from fontTools.pens.recordingPen import DecomposingRecordingPen, RecordingPen
from fontTools.svgLib.path import parse_path

NODE = pathlib.Path(sys.argv[1])
PACK = {"inter": "inter", "mono": "jetbrains-mono"}


def font_file(name):
    family, weight = name.split("-")
    pack = PACK[family]
    return TTFont(NODE / f"@fontsource/{pack}/files/{pack}-latin-{weight}-normal.woff2")


F = {k: font_file(k) for k in ("inter-600", "inter-700", "inter-800", "mono-700")}
out = []


def flatten(rec, tol):
    cs = []
    cur = []

    def add(p, least=None):
        if not cur or math.dist(cur[-1], p) > (tol * 0.6 if least is None else least):
            cur.append(p)

    for op, a in rec:
        if op == "moveTo":
            cur = [a[0]]
        elif op == "lineTo":
            add(a[0], tol * 0.08)
        elif op == "qCurveTo":
            pts = list(a)
            if pts[-1] is None:  # a round contour without a corner
                pts[-1] = ((pts[-2][0] + pts[0][0]) / 2, (pts[-2][1] + pts[0][1]) / 2)
                cur = [pts[-1]]
            p0 = cur[-1]
            for i in range(len(pts) - 1):
                c = pts[i]
                e = pts[i + 1] if i == len(pts) - 2 else ((pts[i][0] + pts[i + 1][0]) / 2, (pts[i][1] + pts[i + 1][1]) / 2)
                n = max(2, min(10, int(math.sqrt((math.dist(p0, c) + math.dist(c, e)) / tol))))
                for k in range(1, n + 1):
                    t = k / n
                    add(
                        (
                            (1 - t) ** 2 * p0[0] + 2 * t * (1 - t) * c[0] + t * t * e[0],
                            (1 - t) ** 2 * p0[1] + 2 * t * (1 - t) * c[1] + t * t * e[1],
                        )
                    )
                p0 = e
        elif op == "curveTo":
            p0 = cur[-1]
            c1, c2, e = a
            n = max(2, min(14, int(math.sqrt((math.dist(p0, c1) + math.dist(c1, c2) + math.dist(c2, e)) / tol))))
            for k in range(1, n + 1):
                t = k / n
                u = 1 - t
                add(tuple(u**3 * p0[i] + 3 * u * u * t * c1[i] + 3 * u * t * t * c2[i] + t**3 * e[i] for i in (0, 1)))
        elif op in ("closePath", "endPath"):
            while len(cur) > 2 and math.dist(cur[0], cur[-1]) < tol * 0.08:
                cur.pop()
            if len(cur) > 2:
                cs.append(cur)
            cur = []
    return cs


def area(c):
    return sum(c[i - 1][0] * c[i][1] - c[i][0] * c[i - 1][1] for i in range(len(c))) / 2


def inside(p, c):
    r = False
    for i in range(len(c)):
        (x1, y1), (x2, y2) = c[i - 1], c[i]
        if (y1 > p[1]) != (y2 > p[1]) and p[0] < (x2 - x1) * (p[1] - y1) / (y2 - y1) + x1:
            r = not r
    return r


def nest(cs):
    cs = [c for c in cs if abs(area(c)) > 1e-7]
    d = [sum(inside(c[0], o) for o in cs if o is not c) for c in cs]
    g = []
    for c, k in zip(cs, d):
        if k % 2 == 0:
            g.append((c, [h for h, m in zip(cs, d) if m == k + 1 and inside(h[0], c)]))
    return g


def emit(name, groups):
    out.append("mesh " + name)
    for o, hs in groups:
        for tag, c in [("o", o)] + [("h", h) for h in hs]:
            out.append(tag + " " + " ".join(f"{v:.5f}" for p in c for v in p))


def text(name, s, size, font, x=0, y=0, align="c"):
    f = F[font]
    gs = f.getGlyphSet()
    cm = f.getBestCmap()
    k = size / f["head"].unitsPerEm
    cap = f["OS/2"].sCapHeight * k
    w = sum(gs[cm[ord(c)]].width for c in s) * k
    px = x - (w / 2 if align == "c" else 0)
    g = []
    for ch in s:
        n = cm[ord(ch)]
        q = pathops.Path()
        gs[n].draw(q.getPen(glyphSet=gs))
        q.simplify(fix_winding=True)
        p = RecordingPen()
        q.draw(p)
        g += nest([[(px + a * k, y - cap / 2 + b * k) for a, b in c] for c in flatten(p.value, 18)])
        px += gs[n].width * k
    if name:
        emit(name, g)
    return w


def icon_file(name):
    f = NODE / f"@phosphor-icons/core/assets/fill/{name}-fill.svg"
    return f if name in ("user", "phone", "identification-card") else NODE / f"simple-icons/icons/{name}.svg"


def svg(name, file, size, x=0, y=0):
    t = icon_file(file).read_text()
    vb = [float(v) for v in re.search(r'viewBox="([^"]+)"', t)[1].split()]
    p = RecordingPen()
    for d in re.findall(r'<path[^>]* d="([^"]+)"', t):
        parse_path(d, p)
    cs = flatten(p.value, vb[2] / 220)
    xs = [a for c in cs for a, _ in c]
    ys = [b for c in cs for _, b in c]
    k = size / max(max(xs) - min(xs), max(ys) - min(ys))
    cx = (max(xs) + min(xs)) / 2
    cy = (max(ys) + min(ys)) / 2
    emit(name, nest([[(x + (a - cx) * k, y - (b - cy) * k) for a, b in c] for c in cs]))


def rect(name, w, h, r, x=0, y=0, n=9):
    c = []
    for cx, cy, a0 in (
        (w / 2 - r, h / 2 - r, 0),
        (-w / 2 + r, h / 2 - r, 90),
        (-w / 2 + r, -h / 2 + r, 180),
        (w / 2 - r, -h / 2 + r, 270),
    ):
        c += [
            (x + cx + r * math.cos(math.radians(a0 + 90 * k / n)), y + cy + r * math.sin(math.radians(a0 + 90 * k / n)))
            for k in range(n + 1)
        ]
    emit(name, [(c, [])])


def card(name, label, font, size, ic=None, h=0.62, r=None, pad=0.3):
    w = text(None, label, size, font)
    W = w + 2 * pad + (0.46 if ic else 0)
    rect(name + "_body", W, h, r or 0.16)
    text(name + "_text", label, size, font, 0.23 if ic else 0)
    if ic:
        svg(name + "_icon", ic, 0.32, -W / 2 + pad + 0.14)
    print(name, round(W, 3))


card("name", "Priya Sharma", "inter-700", 0.31, "user", r=0.305)
card("phone", "98765 43210", "inter-700", 0.31, "phone", r=0.305)
card("pan", "ABCPE1234F", "inter-700", 0.31, "identification-card", r=0.305)
card("tname", "[NAME_1]", "mono-700", 0.34)
card("tphone", "[PHONE_1]", "mono-700", 0.34)
card("tpan", "[PAN_1]", "mono-700", 0.34)
card("atag", "Mail to [NAME_1] is ready", "mono-700", 0.235, h=0.56)
card("areal", "Mail to Priya Sharma is ready", "inter-600", 0.25, h=0.56, r=0.275)
rect("tile", 1.14, 1.14, 0.28)
for n in ("claude", "googlegemini", "githubcopilot", "perplexity", "deepseek", "mistralai"):
    svg("logo_" + n, n, 0.66)
text("logo_chatgpt", "ChatGPT", 0.235, "inter-700")
rect("lap_base", 3.1, 2.05, 0.12)
rect("lap_lid", 3.1, 2.0, 0.14)
rect("lap_screen", 2.92, 1.82, 0.08)
rect("lap_pad", 1.0, 0.52, 0.06)
out.append("mesh lap_keys")
for row, n in enumerate((13, 13, 12, 11, 9)):
    kw = 2.62 / n
    for k in range(n):
        ww = kw - 0.04
        if row == 4 and 3 <= k <= 5:
            if k != 4:
                continue
            ww = kw * 3 - 0.04
        cx, cy, hw, hh = -1.31 + kw * (k + 0.5), 0.68 - 0.205 * row, ww / 2, 0.08
        out.append("o " + " ".join(f"{v:.4f}" for v in (cx - hw, cy - hh, cx + hw, cy - hh, cx + hw, cy + hh, cx - hw, cy + hh)))
rect("bubble", 2.55, 1.02, 0.14)
rect("reply", 2.42, 0.46, 0.14)
svg("user_small", "user", 0.2)
# Small print is drawn eight times larger and scaled down in the film.
Z = 8
x = -1.12
g = 0.045
for i, (a, b, n) in enumerate(
    (
        ("Write a mail to", "Priya Sharma", "name"),
        ("Her number is", "98765 43210", "phone"),
        ("and her PAN is", "ABCPE1234F", "pan"),
    )
):
    y = 0.27 - 0.27 * i
    w = text(None, a, 0.155, "inter-600")
    text("msg_%d" % i, a, 0.155 * Z, "inter-600", x * Z, y * Z, "l")
    text("val_%d" % i, b, 0.155 * Z, "inter-700", (x + w + g) * Z, y * Z, "l")
text("reply_text", "Mail to Priya Sharma is ready", 0.15 * Z, "inter-600")
text("title", "parda", 1.5, "inter-800")
rect("title_bar", 1.05, 0.1, 0.05)
w = text(None, "$ parda protect", 0.27, "mono-700")
rect("cmd_body", w + 0.7, 0.62, 0.15)
text("cmd_text", "$ parda protect", 0.27, "mono-700")
svg("github", "github", 0.4)
(pathlib.Path(__file__).parent / "shapes.txt").write_text("\n".join(out) + "\n")
print(len(out), sum(map(len, out)))
