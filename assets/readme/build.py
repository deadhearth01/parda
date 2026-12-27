"""Draws the README's pictures as SVG. Text becomes outlines, so they look the same everywhere.

    npm install @fontsource/inter @fontsource/jetbrains-mono simple-icons @phosphor-icons/core
    pip install fonttools brotli
    python assets/readme/build.py path/to/node_modules

Fonts: Inter and JetBrains Mono (OFL). Icons: Phosphor (MIT) and Simple Icons (CC0); the logos
belong to their owners.
"""

import pathlib
import re
import sys

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.ttLib import TTFont

NODE = pathlib.Path(sys.argv[1])
OUT = pathlib.Path(__file__).parent

BACK, CARD, EDGE = "#15132E", "#1F1B45", "#34306A"
INK, SOFT = "#F6F4FF", "#BDB8E0"
VIOLET, AMBER = "#8C7BFF", "#F7A823"
SERIES = ("#7C83F7", "#D98A0B")  # checked for contrast and colour blindness on BACK
CREAM, DARK = "#F3EDE2", "#2A1F5C"

FONTS = {}


def font(name):
    if name not in FONTS:
        family, weight = name.split("-")
        pack = {"inter": "inter", "mono": "jetbrains-mono"}[family]
        f = TTFont(NODE / f"@fontsource/{pack}/files/{pack}-latin-{weight}-normal.woff2")
        FONTS[name] = (f, f.getGlyphSet(), f.getBestCmap(), f["head"].unitsPerEm)
    return FONTS[name]


def width(s, size, face="inter-500"):
    _, glyphs, cmap, em = font(face)
    return sum(glyphs[cmap[ord(c)]].width for c in s) * size / em


class Picture:
    def __init__(self, name, w, h, title, desc):
        self.name, self.w, self.h, self.title, self.desc = name, w, h, title, desc
        self.glyphs, self.body, self.css, self.defs = {}, [], "", ""

    def add(self, *parts):
        self.body += parts

    def text(self, x, y, s, size=24, fill=INK, face="inter-500", anchor="l"):
        """One line; `y` is the baseline."""
        _, glyphs, cmap, em = font(face)
        k, w = size / em, width(s, size, face)
        x -= {"l": 0, "m": w / 2, "r": w}[anchor]
        out, at = [], 0
        for c in s:
            g = cmap[ord(c)]
            key = f"{face[0]}{face[-3]}{ord(c):x}"
            if key not in self.glyphs:
                pen = SVGPathPen(glyphs, ntos=lambda v: f"{v:.0f}")
                glyphs[g].draw(pen)
                self.glyphs[key] = pen.getCommands()
            if self.glyphs[key]:
                out.append(f'<use href="#{key}" x="{at:.0f}"/>')
            at += glyphs[g].width
        self.add(f'<g fill="{fill}" transform="translate({x:.1f} {y:.1f}) scale({k:.5f} {-k:.5f})">{"".join(out)}</g>')
        return w

    def lines(self, x, y, s, room, size=22, fill=SOFT, face="inter-400", step=1.4, anchor="l"):
        """Wrapped text; returns the baseline after it."""
        line = ""
        for word in [*s.split(), None]:
            if word is None or width(f"{line} {word}".strip(), size, face) > room:
                self.text(x, y, line, size, fill, face, anchor)
                y += size * step
                line = word or ""
            else:
                line = f"{line} {word}".strip()
        return y

    def box(self, x, y, w, h, r=22, fill=CARD, edge=EDGE, more=""):
        stroke = f' stroke="{edge}" stroke-width="1.5"' if edge else ""
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}"{stroke} {more}/>')

    def icon(self, name, x, y, size, fill=INK, pack="fill"):
        """An icon with its top left corner at x, y."""
        if pack == "brand":
            src = (NODE / f"simple-icons/icons/{name}.svg").read_text()
        else:
            src = (NODE / f"@phosphor-icons/core/assets/{pack}/{name}-{pack}.svg").read_text()
        box = float(re.search(r'viewBox="0 0 (\d+)', src)[1])
        paths = "".join(re.findall(r"<path[^>]*/?>", src)).replace("></path>", "/>")
        paths = re.sub(r"(?<!/)>", "/>", paths)
        self.add(f'<g fill="{fill}" transform="translate({x:.1f} {y:.1f}) scale({size / box:.4f})">{paths}</g>')

    def badge(self, icon, x, y, size=56, fill=VIOLET):
        """An icon on a small tinted tile."""
        self.add(f'<rect x="{x}" y="{y}" width="{size}" height="{size}" rx="{size * .28:.0f}" fill="{fill}" opacity=".16"/>')
        self.icon(icon, x + size * 0.22, y + size * 0.22, size * 0.56, fill)

    def panel(self):
        self.defs += (
            f'<linearGradient id="back" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#1B1740"/>'
            f'<stop offset="1" stop-color="{BACK}"/></linearGradient>'
        )
        self.add(
            f'<rect x="1" y="1" width="{self.w - 2}" height="{self.h - 2}" rx="30" fill="url(#back)" stroke="{EDGE}" stroke-width="1.5"/>'
        )

    def save(self):
        glyphs = "".join(f'<path id="{k}" d="{d}"/>' for k, d in self.glyphs.items() if d)
        css = f"<style>{self.css}</style>" if self.css else ""
        svg = (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" width="{self.w}" height="{self.h}" '
            f'role="img" aria-labelledby="t d"><title id="t">{self.title}</title><desc id="d">{self.desc}</desc>{css}'
            f'<defs>{self.defs}{glyphs}</defs>{"".join(self.body)}</svg>\n'
        )
        path = OUT / f"{self.name}.svg"
        path.parent.mkdir(exist_ok=True)
        path.write_text(svg)
        print(f"{self.name}.svg", len(svg) // 1024, "KB")


# ---- Message: what you type, what the AI gets, what you read ------------


def message():
    p = Picture(
        "message",
        1200,
        560,
        "The same message on each side of parda",
        "You type a mail with Priya Sharma's name, e-mail and PAN. The AI company receives the tags NAME_1, EMAIL_1 and PAN_1. "
        "You read the answer with the real values back in place.",
    )
    p.panel()
    rows = [
        (
            "user",
            AMBER,
            "You type",
            [
                ("Send the offer to ", 0),
                ("Priya Sharma", 1),
                ("at ", 0),
                ("priya.s@mail.in", 1),
                ("with PAN ", 0),
                ("ABCPE1234F", 1),
            ],
        ),
        (
            "robot",
            VIOLET,
            "The AI gets",
            [("Send the offer to ", 0), ("[NAME_1]", 2), ("at ", 0), ("[EMAIL_1]", 2), ("with PAN ", 0), ("[PAN_1]", 2)],
        ),
        (
            "chat-circle",
            AMBER,
            "You read",
            [("Done. The offer for ", 0), ("Priya Sharma", 1), ("is on its way to ", 0), ("priya.s@mail.in", 1)],
        ),
    ]
    for i, (icon, tint, label, parts) in enumerate(rows):
        y = 34 + i * 168
        p.box(34, y, 1132, 150, fill=CARD if i != 1 else "#2A2262", edge=EDGE if i != 1 else "#5B4BC4")
        p.badge(icon, 62, y + 26, 44, tint)
        p.text(122, y + 57, label, 25, INK, "inter-700")
        x = 62
        for s, kind in parts:
            face = ["inter-500", "inter-600", "mono-700"][kind]
            size = 25 if kind != 2 else 24
            w = width(s, size, face)
            if kind:
                x += 10
                p.add(
                    f'<rect x="{x - 10:.0f}" y="{y + 84}" width="{w + 20:.0f}" height="42" rx="10" fill="{[None, AMBER, "#6D5BFF"][kind]}" opacity="{[0, .20, .55][kind]}"/>'
                )
            p.text(x, y + 114, s, size, [INK, "#FFD08A", "#FFE3AE"][kind], face)
            x += w + (18 if kind else 0)
    p.save()


# ---- Flow: how it works, moving -----------------------------------------


def pill(p, cls, s, real, y):
    face, size = ("inter-600", 25) if real else ("mono-700", 24)
    w = width(s, size, face) + 44
    p.add(f'<g class="{cls}">')
    p.add(
        f'<rect x="{-w / 2:.0f}" y="{y - 27}" width="{w:.0f}" height="54" rx="{27 if real else 15}" fill="{CREAM if real else "#4B34D6"}"/>'
    )
    p.text(0, y + 9, s, size, DARK if real else "#FFD27A", face, "m")
    p.add("</g>")


def flow():
    p = Picture(
        "how-it-works",
        1200,
        700,
        "How parda works",
        "Your AI tool sends a message with the name Priya Sharma. On your computer parda swaps it for the tag NAME_1, and only the tag "
        "goes to the AI company. The answer comes back with the tag, and parda puts the real name back for you to read.",
    )
    p.panel()
    p.add(
        f'<rect x="34" y="34" width="826" height="426" rx="24" fill="#1A1640" stroke="{AMBER}" stroke-width="2" stroke-dasharray="3 9" stroke-linecap="round"/>'
    )
    p.icon("lock-key", 62, 56, 28, AMBER)
    p.text(100, 79, "Your computer", 24, "#FFD08A", "inter-600")
    p.box(896, 34, 270, 426, 24, "#1A1640", EDGE)
    p.icon("globe", 922, 56, 28, SOFT)
    p.text(960, 79, "The AI company", 24, SOFT, "inter-600")
    # the two roads
    for y, d in ((190, 1), (352, -1)):
        p.add(f'<path d="M230 {y}H930" stroke="#4A4488" stroke-width="3" stroke-dasharray="2 12" stroke-linecap="round"/>')
        for x in (352, 772):
            p.add(
                f'<path d="M{x - 6 * d} {y - 9}l{11 * d} 9l{-11 * d} 9" fill="none" stroke="#6E66B8" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"/>'
            )
    # behind the curtain
    pill(p, "a", "Priya Sharma", True, 190)
    pill(p, "b", "[NAME_1]", False, 190)
    pill(p, "c", "[NAME_1]", False, 352)
    pill(p, "d", "Priya Sharma", True, 352)
    # both ends
    p.box(66, 128, 166, 286, 24, "#262052", "#4A4488")
    for i, icon in enumerate(("terminal-window", "globe", "desktop")):
        p.badge(icon, 119, 146 + i * 70, 60, VIOLET)
    p.text(149, 388, "Your AI tools", 20, INK, "inter-600", "m")
    p.box(948, 128, 166, 286, 24, "#262052", "#4A4488")
    for i, (name, tint) in enumerate((("claude", "#E58A68"), ("googlegemini", "#8AB4FF"), ("mistralai", "#FF7A3D"))):
        p.icon(name, 1008, 152 + i * 70, 46, tint, "brand")
    p.text(1031, 388, "Any AI", 20, INK, "inter-600", "m")
    # the curtain
    p.defs += (
        '<linearGradient id="fold" x1="0" x2="1"><stop stop-color="#3A22B8"/><stop offset=".35" stop-color="#8E6CFF"/>'
        '<stop offset=".6" stop-color="#6C48F0"/><stop offset="1" stop-color="#3319A6"/></linearGradient>'
        '<linearGradient id="gold" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#FFE3A0"/><stop offset=".45" stop-color="#F2A623"/>'
        '<stop offset="1" stop-color="#8A4E08"/></linearGradient>'
    )
    x0, n, fw = 462, 8, 25
    p.add('<g class="cloth">')
    for i in range(n):
        x = x0 + i * fw
        p.add(
            f'<path d="M{x} 124H{x + fw + 1}V{420}q{-fw / 4:.1f} 10 {-(fw + 1) / 2:.1f} 0q{-fw / 4:.1f} -8 {-(fw + 1) / 2:.1f} 0Z" fill="url(#fold)"/>'
        )
    p.add("</g>")
    p.add(f'<rect x="{x0 - 26}" y="108" width="{n * fw + 52}" height="14" rx="7" fill="url(#gold)"/>')
    for x in (x0 - 30, x0 + n * fw + 30):
        p.add(f'<circle cx="{x}" cy="115" r="14" fill="url(#gold)"/>')
    p.add('<rect x="505" y="246" width="114" height="48" rx="24" fill="#15132E" opacity=".82"/>')
    p.text(562, 279, "parda", 27, INK, "inter-700", "m")
    steps = [
        ("Find", "Names, numbers, IDs and keys are found in under a millisecond.", "magnifying-glass"),
        ("Swap", "Each one becomes a tag. The real value stays in a locked file.", "tag"),
        ("Send", "Only the tagged message goes on to the AI you use.", "arrows-left-right"),
        ("Restore", "Tags in the answer turn back into the real values.", "arrows-clockwise"),
    ]
    for i, (name, what, icon) in enumerate(steps):
        x = 34 + i * 286
        p.box(x, 484, 274, 182, 22)
        p.add(
            f'<rect class="s s{i}" x="{x}" y="484" width="274" height="182" rx="22" fill="none" stroke="{AMBER}" stroke-width="3"/>'
        )
        p.badge(icon, x + 22, 504, 44, AMBER if i % 2 else VIOLET)
        p.text(x + 80, 535, f"{i + 1}. {name}", 25, INK, "inter-700")
        p.lines(x + 22, 580, what, 236, 20)
    p.css = """
.a{transform:translateX(345px)}.b{transform:translateX(765px)}.c{transform:translateX(765px)}.d{transform:translateX(345px)}
.s{opacity:0}
@media (prefers-reduced-motion:no-preference){
.a,.b,.c,.d{animation:9s cubic-bezier(.45,0,.4,1) infinite both}
.a{animation-name:a}.b{animation-name:b}.c{animation-name:c}.d{animation-name:d}
.cloth{transform-origin:562px 115px;animation:sway 4.5s ease-in-out infinite alternate}
.s{animation:9s linear infinite both}.s0{animation-name:s0}.s1{animation-name:s1}.s2{animation-name:s2}.s3{animation-name:s3}
}
@keyframes a{0%{transform:translateX(150px);opacity:0}4%{opacity:1}10%{transform:translateX(330px)}21%{opacity:1}22%,100%{transform:translateX(562px);opacity:0}}
@keyframes b{0%,21%{transform:translateX(562px);opacity:0}22%{transform:translateX(562px);opacity:1}34%{transform:translateX(765px)}45%{transform:translateX(1031px);opacity:1}46%,100%{transform:translateX(1031px);opacity:0}}
@keyframes c{0%,50%{transform:translateX(1031px);opacity:0}52%{opacity:1}60%{transform:translateX(765px)}71%{opacity:1}72%,100%{transform:translateX(562px);opacity:0}}
@keyframes d{0%,71%{transform:translateX(562px);opacity:0}72%{transform:translateX(562px);opacity:1}84%{transform:translateX(345px)}95%{transform:translateX(149px);opacity:1}97%,100%{transform:translateX(149px);opacity:0}}
@keyframes sway{from{transform:skewX(-.8deg)}to{transform:skewX(.8deg)}}
@keyframes s0{0%,4%{opacity:0}7%,15%{opacity:1}18%,100%{opacity:0}}
@keyframes s1{0%,15%{opacity:0}18%,27%{opacity:1}30%,100%{opacity:0}}
@keyframes s2{0%,28%{opacity:0}31%,46%{opacity:1}49%,100%{opacity:0}}
@keyframes s3{0%,66%{opacity:0}69%,93%{opacity:1}96%,100%{opacity:0}}
""".replace("\n", "")
    p.save()


# ---- Cards ---------------------------------------------------------------


def cards(name, title, items, across, height, room=22):
    rows = (len(items) + across - 1) // across
    gap, w = 18, (1200 - 68 - 18 * (across - 1)) / across
    p = Picture(name, 1200, 68 + rows * height + (rows - 1) * gap, title, " ".join(f"{t}: {d}" for _, t, d in items))
    p.panel()
    for i, (icon, head, what) in enumerate(items):
        x, y = 34 + (i % across) * (w + gap), 34 + (i // across) * (height + gap)
        tint = (VIOLET, AMBER)[(i % across + i // across) % 2]
        p.box(round(x, 1), y, round(w, 1), height)
        p.badge(icon, x + 24, y + 24, 54, tint)
        p.text(x + 94, y + 59, head, 25, INK, "inter-700")
        p.lines(x + 24, y + 114, what, w - 44, room)
    p.save()


def features():
    cards(
        "features",
        "What makes parda useful",
        [
            ("wifi-slash", "Works offline", "Finding and swapping happen on your computer. No account, no parda server."),
            ("lightning", "Instant", "About 0.3 ms for a message. You will not notice it is there."),
            ("arrows-clockwise", "Answers stay normal", "You read real names and numbers. Only the AI sees tags."),
            ("shield-check", "Safe when unsure", "Text that parda cannot check is not sent. You can change that."),
            ("vault", "Locked away", "Real values are stored encrypted, with a key only your account can read."),
            ("toggle-right", "Easy to undo", "Turn it off for a moment, or let it put every setting back."),
        ],
        3,
        204,
    )


def finds():
    cards(
        "finds",
        "What parda finds",
        [
            ("user", "People", "Names from India and the world, in any case"),
            ("phone", "Contact", "Phone, e-mail, postal address"),
            ("identification-card", "Indian IDs", "Aadhaar, PAN, GSTIN, UPI, Voter ID, ABHA"),
            ("globe", "World IDs", "SSN, NHS, passport, some 20 countries"),
            ("credit-card", "Money", "Cards, IBAN, accounts, CVV, PIN, wallets"),
            ("key", "Secrets", "API keys, passwords, tokens, one-time codes"),
            ("heartbeat", "Work, health", "Staff, patient and insurance numbers"),
            ("tag", "Your own list", "Any person or word that you add"),
        ],
        4,
        172,
        20,
    )


# ---- Works with -----------------------------------------------------------


def works_with():
    groups = [
        (
            "Coding agents and command line",
            "Run for real through parda against a mock AI",
            [
                ("claudecode", "Claude Code", "#E58A68"),
                (None, "Codex", None),
                ("googlegemini", "Gemini CLI", "#8AB4FF"),
                ("opencode", "OpenCode", INK),
                ("qwen", "Qwen Code", "#9B8CFF"),
                (None, "Crush", None),
                (None, "llm", None),
            ],
        ),
        (
            "AI websites",
            "38 sites, tried in a real browser against mock pages",
            [
                (None, "ChatGPT", None),
                ("claude", "Claude", "#E58A68"),
                ("googlegemini", "Gemini", "#8AB4FF"),
                ("githubcopilot", "Copilot", INK),
                ("perplexity", "Perplexity", "#3FC1CF"),
                ("deepseek", "DeepSeek", "#7E93FF"),
                ("mistralai", "Mistral", "#FF7A3D"),
            ],
        ),
        (
            "Your own code",
            "The usual SDKs, and 30 AI services known by name",
            [
                ("python", "Python", "#7FB2E5"),
                ("nodedotjs", "Node.js", "#7CC46B"),
                ("curl", "curl", "#8FB7D9"),
                ("openrouter", "OpenRouter", "#A7B0FF"),
                ("ollama", "Ollama", INK),
                (None, "Groq", None),
                ("huggingface", "Hugging Face", "#FFD21E"),
            ],
        ),
    ]
    p = Picture(
        "works-with",
        1200,
        34 + 3 * 232 + 16,
        "What parda works with",
        " ".join(f"{g}: {', '.join(n for _, n, _ in items)}." for g, _, items in groups),
    )
    p.panel()
    for r, (head, note, items) in enumerate(groups):
        y = 34 + r * 232
        p.text(38, y + 26, head, 25, INK, "inter-700")
        p.text(1162, y + 25, note, 20, SOFT, "inter-400", "r")
        w = (1132 - 6 * 14) / 7
        for i, (icon, name, tint) in enumerate(items):
            x = 34 + i * (w + 14)
            p.box(round(x, 1), y + 48, round(w, 1), 152, 20)
            if icon:
                p.icon(icon, x + w / 2 - 27, y + 72, 54, tint, "brand")
                p.text(x + w / 2, y + 176, name, 19, INK, "inter-600", "m")
            else:
                p.text(x + w / 2, y + 133, name, 28 if len(name) < 7 else 27, INK, "inter-700", "m")
    p.save()


# ---- Layers ----------------------------------------------------------------


def layers():
    items = [
        ("users-three", "Your list", "People and words you add. Always hidden, in every spelling.", "instant"),
        ("scales", "Rules", "Shapes of IDs, cards and keys, proved with their checksums.", "20 ms per MB"),
        ("user", "Names", "149,000 names and words, letter patterns, and the words around.", "30 ms per MB"),
        ("cpu", "Small model", "Optional. Finds about 3 more in every 100 values.", "tens of ms"),
    ]
    p = Picture(
        "layers",
        1200,
        342,
        "Four layers look at every message",
        " ".join(f"{i + 1}. {t}: {d} ({c})" for i, (_, t, d, c) in enumerate(items)),
    )
    p.panel()
    w = 262
    for i, (icon, head, what, cost) in enumerate(items):
        x = 34 + i * (w + 28)
        last = i == 3
        p.box(
            x,
            34,
            w,
            274,
            22,
            CARD if not last else "none",
            EDGE if not last else "#5A54A0",
            'stroke-dasharray="7 7"' if last else "",
        )
        p.badge(icon, x + 22, 56, 52, (VIOLET, AMBER)[i % 2])
        p.text(x + 88, 91, head, 24, INK, "inter-700")
        p.lines(x + 22, 146, what, w - 40, 20)
        p.icon("gauge", x + 22, 262, 24, AMBER)
        p.text(x + 54, 281, cost, 20, "#FFD08A", "inter-600")
        if i < 3:
            p.add(
                f'<path d="M{x + w + 9} 162l10 9l-10 9" fill="none" stroke="#7D75C8" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>'
            )
    p.save()


# ---- Results ---------------------------------------------------------------


def stats():
    items = [
        ("0", "values leaked", "in 76 browser chats on 38 mock AI sites"),
        ("94%", "of values hidden", "in Nemotron-PII, data parda was not tuned on"),
        ("0.3 ms", "for a message", "without the model, on a 4-core cloud machine"),
        ("831", "tests pass", "plus 72,000 generated texts in the stress run"),
    ]
    p = Picture("results", 1200, 268, "Results in short", " ".join(f"{a} {b}, {c}." for a, b, c in items))
    p.panel()
    for i, (big, head, what) in enumerate(items):
        x = 34 + i * 286
        p.box(x, 34, 274, 200)
        p.text(x + 24, 98, big, 54, "#FFC866" if i % 2 else "#A99CFF", "inter-800")
        p.text(x + 24, 140, head, 23, INK, "inter-700")
        p.lines(x + 24, 174, what, 234, 18.5)
    p.save()


def chart():
    data = [
        ("Names", 94, 96),
        ("E-mail, phone, address", 97, 89),
        ("Government, health, vehicle IDs", 97, 90),
        ("Cards, accounts, CVV, PIN", 95, 93),
        ("Logins, keys, staff IDs, devices", 85, 72),
        ("All of these", 94, 87),
        ("All, with the optional model", 97, 92),
    ]
    top, step = 142, 78
    p = Picture(
        "results-by-kind",
        1200,
        top + step * len(data) + 62,
        "Share of personal values hidden, by kind",
        " ".join(f"{n}: Nemotron-PII {a}%, Gretel {b}%." for n, a, b in data),
    )
    p.panel()
    p.text(38, 66, "Share of personal values hidden", 27, INK, "inter-700")
    x = 38
    for tint, name in zip(SERIES, ("Nemotron-PII", "Gretel")):
        p.add(f'<rect x="{x}" y="88" width="20" height="20" rx="5" fill="{tint}"/>')
        x += 30 + p.text(x + 30, 105, name, 20, SOFT, "inter-500") + 28
    x0, span = 420, 670
    bottom = top + step * len(data) - 8
    for v in (0, 25, 50, 75, 100):
        gx = x0 + span * v / 100
        p.add(f'<path d="M{gx} {top - 8}V{bottom}" stroke="{EDGE}" stroke-width="{2 if v == 0 else 1}"/>')
        p.text(gx, bottom + 32, f"{v}%", 18, SOFT, "inter-400", "m")
    for i, (name, *values) in enumerate(data):
        y = top + i * step
        strong = i >= 5
        p.text(x0 - 22, y + 34, name, 21, INK if strong else SOFT, "inter-700" if strong else "inter-500", "r")
        for j, v in enumerate(values):
            w, by = span * v / 100, y + 4 + j * 25
            p.add(f'<path d="M{x0} {by}h{w - 5:.1f}q5 0 5 5v13q0 5 -5 5h{-(w - 5):.1f}Z" fill="{SERIES[j]}"/>')
            p.text(x0 + w + 12, by + 18, f"{v}%", 19, INK, "inter-600")
    p.save()


# ---- Buttons and heading icons ----------------------------------------------


def button(name, label, icon, strong=False):
    w = round(width(label, 22, "inter-600")) + 82
    p = Picture(f"buttons/{name}", w, 56, label, label)
    p.box(1, 1, w - 2, 54, 16, "#5B3FE0" if strong else "#1F1B45", "#8C7BFF" if strong else "#4A4488")
    p.icon(icon, 20, 14, 28, "#FFD27A" if strong else "#C9C1FF")
    p.text(60, 36, label, 22, "#FFFFFF", "inter-600")
    p.save()


def badge(name, icon, key, value, tint="#5B3FE0", pack="fill"):
    """A small two-part badge, drawn here so that no outside service is needed."""
    a = round(width(key, 15, "inter-600")) + 42
    b = round(width(value, 15, "inter-700")) + 22
    p = Picture(f"badges/{name}", a + b, 30, f"{key}: {value}", f"{key}: {value}")
    p.defs += f'<clipPath id="r"><rect width="{a + b}" height="30" rx="8"/></clipPath>'
    p.add(
        f'<g clip-path="url(#r)"><rect width="{a}" height="30" fill="#2B2650"/><rect x="{a}" width="{b}" height="30" fill="{tint}"/></g>'
    )
    p.icon(icon, 11, 7, 16, "#FFD27A", pack)
    p.text(33, 20.5, key, 15, "#FFFFFF", "inter-600")
    p.text(a + 11, 20.5, value, 15, "#FFFFFF" if tint != AMBER else "#221A00", "inter-700")
    p.save()


def heading_icon(name, icon):
    p = Picture(f"icons/{name}", 64, 64, name, name)
    p.add('<rect width="64" height="64" rx="18" fill="#5B3FE0"/>')
    p.icon(icon, 13, 13, 38, "#FFD27A")
    p.save()


message()
flow()
features()
finds()
works_with()
layers()
stats()
chart()
button("install", "Install", "download-simple", True)
button("film", "Watch with sound", "play", True)
button("how", "How it works", "eye-slash")
button("results", "Test results", "gauge")
button("docs", "Docs", "book-open")
button("macos", "macOS", "apple-logo")
button("linux", "Linux", "linux-logo")
button("windows", "Windows", "windows-logo")
button("source", "From source", "code")
badge("license", "scales", "license", "Apache-2.0 or MIT")
badge("rust", "rust", "Rust", "1.89+", pack="brand")
badge("systems", "desktop", "runs on", "macOS, Linux, Windows")
badge("offline", "wifi-slash", "works", "offline", AMBER)
badge("welcome", "git-branch", "pull requests", "welcome", AMBER)
for name, icon in {
    "message": "chat-circle",
    "install": "download-simple",
    "how": "eye-slash",
    "works": "puzzle-piece",
    "finds": "magnifying-glass",
    "commands": "terminal-window",
    "privacy": "lock-key",
    "open": "hand-heart",
    "docs": "book-open",
    "results": "gauge",
    "why": "shield-check",
}.items():
    heading_icon(name, icon)
