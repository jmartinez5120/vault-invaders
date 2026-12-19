# SPDX-License-Identifier: MIT
# Copyright (c) 2026 John Robert Martinez
"""Generate the animated README art: hero.svg, badges.svg and demo.svg.

Dev-only helper, standard library only. Run from the repository root:

    python docs/assets/make_readme_art.py

The SVGs animate with SMIL (no JavaScript), which GitHub renders in READMEs.
The demo screen mirrors the TUI's drawing code (draw_header, draw_list,
draw_detail, draw_agent_modal, draw_toast); entries in it are made up.
"""
import random
from html import escape
from pathlib import Path

OUT = Path(__file__).resolve().parent

BG = "#070b0a"
PANEL = "#0b1110"
EDGE = "#1d2a27"
GREEN = "#39ff6a"
DIM = "#4d6157"
TEXT = "#cfe3d6"
MUTED = "#6f8f7c"
RED = "#ff5f6d"
YELLOW = "#ffd640"
CYAN = "#46dcff"
MAGENTA = "#d27dff"
BLUE = "#7aa2f7"
FONT = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace"

# Original pixel creature: a padlock with eyes, a keyhole mouth and legs.
SPRITE = [
    "....XXXXX....",
    "...XX...XX...",
    "..XX.....XX..",
    "..XX.....XX..",
    "..XX.....XX..",
    "XXXXXXXXXXXXX",
    "XXXXXXXXXXXXX",
    "XXX..XXX..XXX",
    "XXX..XXX..XXX",
    "XXXXXXXXXXXXX",
    "XXXXX...XXXXX",
    "XXXXXX.XXXXXX",
    "XXXXXXXXXXXXX",
    ".XX.X...X.XX.",
    "XX.........XX",
]

GLOW = ('<filter id="glow" x="-50%" y="-50%" width="200%" height="200%">'
        '<feGaussianBlur stdDeviation="{s}" result="b"/>'
        '<feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>')


def svg(w, h, body, label):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" '
            f'width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="{escape(label)}" '
            f'font-family="{FONT}">\n<title>{escape(label)}</title>\n{body}\n</svg>\n')


def stars(rnd, n, x0, y0, x1, y1):
    out = []
    for _ in range(n):
        x, y = rnd.uniform(x0, x1), rnd.uniform(y0, y1)
        r = rnd.choice([0.6, 0.7, 0.9, 1.2])
        dur, begin = rnd.uniform(2.0, 5.5), rnd.uniform(0, 4)
        out.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r}" fill="#ffffff" opacity="0.5">'
                   f'<animate attributeName="opacity" values="0.15;0.9;0.15" dur="{dur:.1f}s" '
                   f'begin="{begin:.1f}s" repeatCount="indefinite"/></circle>')
    return "\n".join(out)


# ── hero.svg ────────────────────────────────────────────────────────────
def hero():
    W, H = 960, 320
    rnd = random.Random(1978)
    b = [f'<defs>{GLOW.format(s=3)}'
         f'<linearGradient id="tg" x1="0" x2="1"><stop offset="0" stop-color="{GREEN}"/>'
         f'<stop offset="1" stop-color="{CYAN}"/></linearGradient>'
         f'<radialGradient id="neb" cx="0.12" cy="0.4" r="0.5"><stop offset="0" stop-color="#1f7a43" '
         f'stop-opacity="0.35"/><stop offset="1" stop-color="{PANEL}" stop-opacity="0"/></radialGradient>'
         f'<clipPath id="type"><rect x="66" y="240" height="24" width="0">'
         f'<animate attributeName="width" dur="8s" repeatCount="indefinite" calcMode="discrete" '
         f'values="0;9;18;27;36;45;54;0" keyTimes="0;0.10;0.13;0.16;0.19;0.22;0.25;0.9"/></rect></clipPath>'
         f'</defs>',
         f'<rect x="1" y="1" width="{W-2}" height="{H-2}" rx="16" fill="{PANEL}" stroke="{EDGE}" stroke-width="1.5"/>',
         f'<rect x="1" y="1" width="{W-2}" height="{H-2}" rx="16" fill="url(#neb)"/>',
         stars(rnd, 60, 12, 12, W - 12, H - 12)]

    # Sprite, bobbing, with shots.
    cell, sx, sy = 6, 48, 58
    rects = "".join(f'<rect x="{c*cell}" y="{r*cell}" width="{cell-1}" height="{cell-1}"/>'
                    for r, line in enumerate(SPRITE) for c, ch in enumerate(line) if ch == "X")
    b.append(f'<g fill="{GREEN}" filter="url(#glow)" transform="translate({sx} {sy})">'
             f'<animateTransform attributeName="transform" type="translate" '
             f'values="{sx} {sy};{sx} {sy-5};{sx} {sy}" dur="2.4s" repeatCount="indefinite"/>{rects}</g>')
    for begin in (0, 0.6):
        b.append(f'<rect x="{sx+37}" y="46" width="3" height="9" fill="{YELLOW}" opacity="0" filter="url(#glow)">'
                 f'<animate attributeName="y" values="48;-12" dur="1.2s" begin="{begin}s" repeatCount="indefinite"/>'
                 f'<animate attributeName="opacity" values="1;1;0" keyTimes="0;0.7;1" dur="1.2s" '
                 f'begin="{begin}s" repeatCount="indefinite"/></rect>')

    # Eyebrow, title, tagline, prompt, footer.
    b.append(f'<text x="148" y="78" font-size="11" letter-spacing="2.5" fill="{MUTED}">'
             f'◆ OFFLINE VAULT · BUILT FOR AI AGENTS</text>')
    b.append(f'<text x="146" y="130" font-size="46" font-weight="700" fill="url(#tg)" '
             f'filter="url(#glow)" letter-spacing="1">VAULT INVADERS</text>')
    b.append(f'<text x="48" y="190" font-size="15" fill="{TEXT}">'
             f'Encrypted, offline, keyboard-driven password vault.</text>')
    b.append(f'<text x="48" y="212" font-size="15" fill="{TEXT}">'
             f'AI agents use your credentials without seeing them.</text>')
    b.append(f'<text x="48" y="257" font-size="16" font-weight="700" fill="{GREEN}">❯</text>')
    b.append(f'<text x="66" y="257" font-size="15" fill="{TEXT}" clip-path="url(#type)">invade</text>')
    b.append(f'<rect x="68" y="244" width="8" height="17" fill="{GREEN}">'
             f'<animate attributeName="x" dur="8s" repeatCount="indefinite" calcMode="discrete" '
             f'values="68;77;86;95;104;113;122;68" keyTimes="0;0.10;0.13;0.16;0.19;0.22;0.25;0.9"/>'
             f'<animate attributeName="opacity" values="1;0" dur="1s" calcMode="discrete" '
             f'repeatCount="indefinite"/></rect>')
    b.append(f'<text x="48" y="292" font-size="10" letter-spacing="1.6" fill="{DIM}">'
             f'ARGON2ID · AES-256-GCM · CHACHA20-POLY1305 · ML-KEM-1024 · MCP</text>')

    # Data-flow graph from the unlocked vault.
    nx, ny, tx = 584, 170, 752
    b.append(f'<line x1="{nx+8}" y1="{ny}" x2="{W-24}" y2="{ny}" stroke="{EDGE}" stroke-width="1.5" '
             f'stroke-dasharray="3 5"/>')
    targets = [
        (58, GREEN, "vault.enc", "● AES-256-GCM ⊕ CHACHA20"),
        (122, CYAN, "tokens/<id>.bundle", "◆ SCOPED · EXPIRING"),
        (218, YELLOW, "run_with_secret", "● OUTPUT [REDACTED]"),
        (282, MAGENTA, "audit.log", "● X25519 + ML-KEM-1024"),
    ]
    for i, (ty, col, name, status) in enumerate(targets):
        d = f"M{nx+8},{ny} C{nx+70},{ny} {tx-90},{ty} {tx},{ty}"
        b.append(f'<path id="p{i}" d="{d}" fill="none" stroke="{col}" stroke-width="2.2" '
                 f'stroke-linecap="round" opacity="0.85" pathLength="1" stroke-dasharray="1" stroke-dashoffset="0">'
                 f'<animate attributeName="stroke-dashoffset" values="1;0" dur="1.3s" begin="{i*0.25}s" '
                 f'fill="freeze"/></path>')
        begin = 1.4 + i * 0.45
        b.append(f'<circle r="3.5" fill="{col}" opacity="0" filter="url(#glow)">'
                 f'<animateMotion dur="2.6s" begin="{begin}s" repeatCount="indefinite">'
                 f'<mpath href="#p{i}" xlink:href="#p{i}"/></animateMotion>'
                 f'<animate attributeName="opacity" values="0;1;1;0" keyTimes="0;0.1;0.85;1" dur="2.6s" '
                 f'begin="{begin}s" repeatCount="indefinite"/></circle>')
        b.append(f'<circle cx="{tx}" cy="{ty}" r="4.5" fill="{col}" filter="url(#glow)">'
                 f'<animate attributeName="r" values="4;6;4" dur="2s" begin="{i*0.5}s" repeatCount="indefinite"/></circle>')
        b.append(f'<text x="{tx+12}" y="{ty+1}" font-size="13" font-weight="700" fill="{col}">{escape(name)}</text>')
        b.append(f'<text x="{tx+12}" y="{ty+16}" font-size="10" fill="{col}" opacity="0.75">{escape(status)}</text>')
    b.append(f'<circle cx="{nx}" cy="{ny}" r="7" fill="{PANEL}" stroke="{TEXT}" stroke-width="2.5"/>')
    b.append(f'<text x="{nx}" y="{ny-16}" font-size="10" fill="{MUTED}" text-anchor="middle" '
             f'letter-spacing="1">vault</text>')
    return svg(W, H, "\n".join(b), "Vault Invaders: offline password vault for the terminal")


# ── badges.svg ──────────────────────────────────────────────────────────
def badges():
    items = [("PYTHON", "3.10+", CYAN), ("MACOS · LINUX", "TERMINAL", BLUE),
             ("CRYPTO", "AES-256 + CHACHA20", GREEN), ("POST-QUANTUM", "ML-KEM-1024", MAGENTA),
             ("NETWORK", "NONE", YELLOW), ("LICENSE", "MIT", "#e8d36b")]
    cw, h, gap, maxw = 7.6, 30, 10, 860  # 11px mono (6.6) + 1px letter spacing
    sized = [(label, value, col, len(label) * cw + 22, len(value) * cw + 22) for label, value, col in items]
    rows, cur, curw = [], [], 0.0
    for it in sized:
        w = it[3] + it[4]
        if cur and curw + gap + w > maxw:
            rows.append((cur, curw))
            cur, curw = [], 0.0
        curw += (gap if cur else 0) + w
        cur.append(it)
    rows.append((cur, curw))
    width = max(rw for _, rw in rows)
    parts = []
    for r, (row, rw) in enumerate(rows):
        x, y = (width - rw) / 2, r * (h + gap)
        for label, value, col, lw, vw in row:
            parts.append(f'<rect x="{x:.1f}" y="{y}" width="{lw+vw:.1f}" height="{h}" fill="{BG}"/>'
                         f'<text x="{x+11:.1f}" y="{y+19.5}" font-size="11" letter-spacing="1" fill="{TEXT}">{escape(label)}</text>'
                         f'<rect x="{x+lw:.1f}" y="{y}" width="{vw:.1f}" height="{h}" fill="{col}"/>'
                         f'<text x="{x+lw+11:.1f}" y="{y+19.5}" font-size="11" font-weight="700" letter-spacing="1" '
                         f'fill="{BG}">{escape(value)}</text>')
            x += lw + vw + gap
    return svg(int(width), len(rows) * (h + gap) - gap, "\n".join(parts),
               "Python 3.10+, macOS and Linux terminal, AES-256 + ChaCha20, ML-KEM-1024, no network, MIT")


# ── demo.svg (animated TUI) ─────────────────────────────────────────────
COLS, ROWS, CW, LH = 116, 28, 7.8, 19
OX, OY = 24, 50
DUR = 16.0


def cx(col):
    return OX + col * CW


def ry(row):
    return OY + row * LH


def T(col, row, s, fill=GREEN, bold=False, size=13, fit=False):
    extra = ' font-weight="700"' if bold else ""
    if fit:
        extra += f' textLength="{len(s)*CW:.1f}" lengthAdjust="spacingAndGlyphs"'
    return (f'<text x="{cx(col):.1f}" y="{ry(row)+14:.1f}" font-size="{size}" fill="{fill}"{extra} '
            f'xml:space="preserve">{escape(s)}</text>')


def R(col, row, ncols, fill, nrows=1):
    return (f'<rect x="{cx(col):.1f}" y="{ry(row):.1f}" width="{ncols*CW:.1f}" '
            f'height="{nrows*LH:.1f}" fill="{fill}"/>')


def visible(spans, default, dur=None):
    """<g> shown only during the given (start, end) seconds of the loop."""
    dur = dur or DUR
    times = sorted({0.0, *[min(t, dur) for s in spans for t in s]} - {dur})
    vals = ["1" if any(a <= t < b for a, b in spans) else "0" for t in times]
    kt = ";".join(f"{t/dur:.4f}" for t in times)
    return (f'<g opacity="{default}"><animate attributeName="opacity" calcMode="discrete" dur="{dur}s" '
            f'repeatCount="indefinite" values="{";".join(vals)}" keyTimes="{kt}"/>')


ENTRIES = [
    dict(system="GitHub", username="octocat", env="DEV", fav=True, ai=False, tag="WORK",
         url="https://github.com/login", notes="2FA: hardware key in drawer"),
    dict(system="AWS Console", username="deploy-bot", env="PROD", fav=False, ai=False),
    dict(system="Postgres (staging)", username="app_rw", env="TEST", fav=False, ai=True, tag="SERVER",
         hostname="db.staging.example", port="5432"),
    dict(system="Gmail", username="player.one", env="DEV", fav=True, ai=False),
    dict(system="Stripe Dashboard", username="billing", env="TEST", fav=False, ai=False),
    dict(system="Home Router", username="admin", env="DEV", fav=False, ai=False),
]
ENV_BG = {"DEV": GREEN, "TEST": YELLOW, "PROD": RED}
TAG_BG = {"WORK": CYAN, "SERVER": RED}


def header():
    o = [T(0, 0, "─" * COLS, DIM, fit=True), R(COLS - 6, 0, 6, BG), T(COLS - 6, 0, " 4:52 ", DIM),
         T(2, 1, "👾", GREEN, size=12), T(5, 1, " VAULT INVADERS ", GREEN, bold=True),
         T(COLS - 11 - 16, 1, " 6 entries ", DIM), T(COLS - 15, 1, "[R]EFRESH", CYAN),
         T(COLS - 5, 1, "[L]CK", RED), T(0, 2, "─" * COLS, DIM, fit=True)]
    tx = 1
    for i, label in enumerate(["⌕ Credentials", "+ Add New", "📥 Import", "⚙ Config", "🛡 Audit"]):
        padded = f" {label} "
        if i == 0:
            o += [R(tx, 3, len(padded), GREEN), T(tx, 3, padded, BG, bold=True)]
        else:
            o.append(T(tx, 3, padded, DIM))
        tx += len(padded) + 1
    o += [T(COLS - 13, 3, " 🛡 QUANTUM ", MAGENTA), T(0, 4, "═" * COLS, DIM, fit=True)]
    return o


def left_pane(sel, active):
    split, w = 40, 39
    o = [T(0, 5, "┌" + "─" * (split - 2) + "┐", DIM, fit=True), T(0, 6, "│", DIM),
         T(1, 6, " ⌕ fuzzy search...", DIM), T(split - 1, 6, "│", DIM),
         T(0, 7, "└" + "─" * (split - 2) + "┘", DIM, fit=True)]
    o += [T(split, r, "│", DIM) for r in range(5, ROWS - 2)]
    for i, e in enumerate(ENTRIES):
        row = 8 + i * 2
        fav = "★ " if e["fav"] else ""
        if i == sel:
            bg = RED if active else GREEN
            o += [R(0, row, w, bg, 2), T(2, row, " ▸ ", BG, bold=True),
                  T(5, row, fav + e["system"], BG, bold=True), T(2, row + 1, " └ " + e["username"], BG, bold=True)]
            if active:
                o += [T(0, row, "▐", RED), T(w - 1, row, "▌", RED), T(0, row + 1, "▐", RED), T(w - 1, row + 1, "▌", RED)]
        else:
            if fav:
                o += [T(2, row, "★", YELLOW), T(4, row, e["system"], GREEN)]
            else:
                o.append(T(2, row, e["system"], GREEN))
            o.append(T(2, row + 1, "└ " + e["username"], DIM))
        badge = f" {e['env']} "
        bc = w - len(badge) - 1
        o += [R(bc, row, len(badge), ENV_BG[e["env"]]), T(bc, row, badge, BG, bold=i == sel)]
        if e["ai"]:
            o.append(T(bc - 4, row, " AI ", BG if i == sel else DIM))
    o.append(T(1, ROWS - 3, "[+] NEW ENTRY", CYAN, bold=True))
    return o


def detail(e, reveal=False):
    rx, rw = 42, COLS - 43
    ec = ENV_BG[e["env"]]
    o = [T(rx + 2, 5, "╔" + "═" * (rw - 6) + "╗", ec, fit=True), T(rx + 2, 6, "║", ec),
         T(rx + 4, 6, ("★ " if e["fav"] else "") + e["system"], GREEN, bold=True),
         T(rx + rw - 4, 6, "║", ec), T(rx + 2, 7, "╚" + "═" * (rw - 6) + "╝", ec, fit=True)]
    badge = f" {e['env']} "
    bx = rx + rw - 4 - len(badge) - 1
    o += [R(bx, 6, len(badge), ec), T(bx, 6, badge, BG)]
    if e.get("tag"):
        tb = f" {e['tag']} "
        tx = bx - len(tb) - 1
        o += [R(tx, 6, len(tb), TAG_BG[e["tag"]]), T(tx, 6, tb, BG)]
    row = 9
    o += [T(rx + 2, row, "USERNAME", DIM), T(rx + 4, row + 1, e["username"], GREEN),
          T(rx + rw - 14, row + 1, "[C]opy User", CYAN)]
    row += 3
    pw = "Tr0ub4dor&3-stapl3" if reveal else "•" * 16
    o += [T(rx + 2, row, "PASSWORD", DIM), T(rx + 4, row + 1, pw, GREEN),
          T(rx + rw - 22, row + 1, "[H]ide" if reveal else "[S]how", YELLOW),
          T(rx + rw - 14, row + 1, "[P]opy Pass", CYAN)]
    row += 3
    for label, key in [("HOSTNAME", "hostname"), ("PORT", "port"), ("URL", "url"),
                       ("DESCRIPTION", "description"), ("NOTES", "notes")]:
        val = e.get(key, "")
        if not val and key != "notes":
            continue
        o.append(T(rx + 2, row, label, DIM))
        if key == "url":
            o.append(T(rx + rw - 13, row, "[U]rl Copy", CYAN))
        if key == "notes":
            o.append(T(rx + rw - 10, row, "[N]otes", CYAN))
        o.append(T(rx + 4, row + 1, val or "(empty)", GREEN if val else DIM))
        row += 3
    o.append(T(rx + 2, row, "─" * (rw - 6), DIM, fit=True))
    ox = rx + 4
    for act in ["[E]dit", "[W] Dup", "[X]port", "[D]elete", "[B]ack"]:
        c = RED if "Delete" in act else CYAN if "port" in act else GREEN
        o.append(T(ox, row + 1, act, c))
        ox += len(act) + 3
    return o


def modal():
    bw = 66
    lines = [("claude-code (pid 48213) wants:", GREEN, False),
             ("  run_with_secret  Postgres (staging) / app_rw  [TEST]", CYAN, True),
             ("  program: /opt/homebrew/bin/psql", GREEN, False),
             ("  $ psql -c 'select count(*) from orders'", GREEN, False),
             ("  fields: password", DIM, False),
             ("", TEXT, False),
             ("[1] Allow once  [2] Allow for session  [3] Deny  [L] Lock", YELLOW, True)]
    bh = len(lines) + 2
    bx, by = COLS // 2 - bw // 2, ROWS // 2 - bh // 2
    o = [R(bx, by, bw, BG, bh)]
    title = "═ AGENT REQUEST "
    o.append(T(bx, by, "╔" + title + "═" * (bw - 2 - len(title)) + "╗", YELLOW, bold=True, fit=True))
    for i, (text, col, bold) in enumerate(lines, 1):
        o += [T(bx, by + i, "║", YELLOW, bold=True), T(bx + bw - 1, by + i, "║", YELLOW, bold=True)]
        if text:
            o.append(T(bx + 2, by + i, text, col, bold=bold))
    # The [1] key is pressed near the end.
    o.append(visible([(13.0, 14.5)], 0))
    o += [R(bx + 2, by + len(lines), 14, GREEN), T(bx + 2, by + len(lines), "[1] Allow once", BG, bold=True), "</g>"]
    # Countdown on the bottom border.
    tail = "══════╝"
    for k, (a, b2) in enumerate([(9.5, 10.5), (10.5, 11.5), (11.5, 12.5), (12.5, 13.5), (13.5, 14.5)]):
        cd = f" {60 - k}s "
        o.append(visible([(a, b2)], 0))
        o.append(T(bx, by + bh - 1, "╚" + "═" * (bw - 1 - len(cd) - len(tail)) + cd + tail, YELLOW,
                   bold=True, fit=True))
        o.append("</g>")
    return o


def toast(msg):
    m = f" 👾 {msg} "
    col = COLS // 2 - len(m) // 2
    return [R(col, ROWS - 2, len(m) + 1, GREEN), T(col, ROWS - 2, m, BG, bold=True)]


def demo():
    W = int(OX * 2 + COLS * CW)
    H = int(OY + ROWS * LH + 18)
    rnd = random.Random(7)
    b = [f'<rect x="1" y="1" width="{W-2}" height="{H-2}" rx="12" fill="{BG}" stroke="{EDGE}" stroke-width="1.5"/>',
         '<circle cx="22" cy="20" r="6" fill="#ff5f57"/><circle cx="42" cy="20" r="6" fill="#febc2e"/>'
         '<circle cx="62" cy="20" r="6" fill="#28c840"/>',
         f'<text x="{W/2}" y="24" font-size="12" fill="{DIM}" text-anchor="middle">invade — {COLS}×{ROWS}</text>',
         stars(rnd, 22, cx(2), ry(20) + 6, cx(37), ry(ROWS - 3) - 4)]
    b += header()
    gh, pg = ENTRIES[0], ENTRIES[2]
    help_detail = " C:User P:Pass U:URL S:Show F:Fav G:Gen N:Notes E:Edit W:Dup X:Export D:Del ESC:Back "

    b.append(visible([(0, 3.5)], 1))           # GitHub selected in the list
    b += left_pane(0, False) + detail(gh) + ["</g>"]
    b.append(visible([(3.5, 5.5), (7.5, DUR)], 0))  # Postgres opened, password hidden
    b += left_pane(2, True) + detail(pg) + [T(0, ROWS - 1, help_detail, DIM), "</g>"]
    b.append(visible([(5.5, 7.5)], 0))          # password shown
    b += left_pane(2, True) + detail(pg, reveal=True) + [T(0, ROWS - 1, help_detail, DIM), "</g>"]
    b.append(visible([(7.5, 9.5)], 0))
    b += toast("PASSWORD COPIED (15s)") + ["</g>"]
    b.append(visible([(9.5, 14.5)], 0))
    b += modal() + ["</g>"]
    return svg(W, H, "\n".join(b),
               "Animated demo of the Vault Invaders terminal UI: browsing entries, revealing and "
               "copying a password, and approving an AI agent request")


# ── agents.svg: how run_with_secret keeps secrets out of the model ─────
def agents():
    W, H, D = 960, 420, 12.0
    rnd = random.Random(42)
    b = [f'<defs>{GLOW.format(s=2.5)}'
         f'<linearGradient id="ag" x1="0" x2="1"><stop offset="0" stop-color="{GREEN}"/>'
         f'<stop offset="1" stop-color="{CYAN}"/></linearGradient>'
         f'<marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
         f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{DIM}"/></marker></defs>',
         f'<rect x="1" y="1" width="{W-2}" height="{H-2}" rx="16" fill="{PANEL}" stroke="{EDGE}" stroke-width="1.5"/>',
         stars(rnd, 30, 12, 12, W - 12, 100),
         f'<text x="40" y="46" font-size="11" letter-spacing="2.5" fill="{MUTED}">◆ BUILT FOR AI AGENTS</text>',
         f'<text x="40" y="80" font-size="24" font-weight="700" fill="url(#ag)" filter="url(#glow)">'
         f'Agents use your credentials. They never see them.</text>']

    def at(t0, t1=None):
        return visible([(t0, t1 if t1 is not None else D)], 0, D)

    def txt(x, y, s, fill=TEXT, size=11, bold=False, opacity=None):
        extra = (' font-weight="700"' if bold else "") + (f' opacity="{opacity}"' if opacity else "")
        return f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}"{extra} xml:space="preserve">{escape(s)}</text>'

    cards = [(32, 262, GREEN, "AI AGENT", "claude-code · cursor · any MCP client"),
             (362, 236, CYAN, "VAULT INVADERS", "MCP server · stdio · read-only"),
             (666, 262, YELLOW, "CHILD PROCESS", "/opt/homebrew/bin/psql")]
    for x, w, c, title, sub in cards:
        b += [f'<rect x="{x}" y="110" width="{w}" height="276" rx="12" fill="{BG}" stroke="{c}" '
              f'stroke-opacity="0.45" stroke-width="1.5"/>',
              txt(x + 14, 136, title, c, 13, True), txt(x + 14, 153, sub, MUTED, 10)]

    # Arrows between the cards.
    lanes = [(294, 362, 196, "request"), (598, 666, 222, "secret"),
             (666, 598, 300, "output"), (362, 294, 330, "redacted")]
    for x1, x2, y, label in lanes:
        b.append(f'<line x1="{x1+4}" y1="{y}" x2="{x2-4 if x2 > x1 else x2+4}" y2="{y}" stroke="{DIM}" '
                 f'stroke-width="1.5" stroke-dasharray="3 4" marker-end="url(#ah)"/>')
        b.append(f'<text x="{(x1+x2)/2}" y="{y-7}" font-size="9" fill="{MUTED}" text-anchor="middle">{label}</text>')

    def packet(x1, x2, y, t0, t1, col, r=4.5):
        k0, k1 = t0 / D, t1 / D
        return (at(t0, t1) + f'<circle r="{r}" cy="{y}" cx="{x1}" fill="{col}" filter="url(#glow)">'
                f'<animate attributeName="cx" dur="{D}s" repeatCount="indefinite" calcMode="linear" '
                f'values="{x1};{x1};{x2};{x2}" keyTimes="0;{k0:.4f};{k1:.4f};1"/></circle></g>')

    # 1. The agent's request: names and field names only.
    b += [f'<rect x="44" y="166" width="238" height="176" rx="6" fill="{PANEL}" stroke="{EDGE}"/>',
          txt(52, 180, "model context", MUTED, 9)]
    req = ["> run_with_secret(", "    system='Postgres (staging)',", "    command=['psql', '-c', ...],",
           "    env={'PGPASSWORD': 'password'})"]
    for i, line in enumerate(req):
        b += [at(0.3 + i * 0.2), txt(52, 198 + i * 15, line, GREEN if i == 0 else TEXT), "</g>"]
    b += [at(1.1), f'<text x="276" y="258" font-size="9" fill="{MUTED}" text-anchor="end">a field name, not a value ↑</text>', "</g>"]
    b.append(packet(298, 358, 196, 1.2, 1.9, GREEN))

    # 2. The vault's checks, then the secret goes to the child only.
    checks = ["✓ approved: you or a token", "✓ program on the allowlist",
              "✓ under the rate limit", "✓ audit record sealed"]
    for i, line in enumerate(checks):
        b += [at(2.1 + i * 0.4), txt(376, 184 + i * 20, line, CYAN if i == 0 else TEXT, 10.5), "</g>"]
    b.append(packet(602, 662, 222, 3.8, 4.5, YELLOW, 5.5))

    # 3. The child runs with the secret in its environment, and leaks it on stderr.
    b += [txt(680, 182, "environment", MUTED, 9), txt(680, 200, "PGPASSWORD=", TEXT)]
    b += [at(4.5, 9.4), txt(752, 200, "Tr0ub4dor&3-stapl3", YELLOW, 11, True), "</g>"]
    b += [at(9.4), txt(752, 200, "(gone: process exited)", MUTED), "</g>"]
    b += [txt(680, 232, "stdout", MUTED, 9)]
    for i, line in enumerate([" count", "-------", "    42"]):
        b += [at(4.9 + i * 0.15), txt(680, 250 + i * 14, line, TEXT), "</g>"]
    b += [txt(680, 306, "stderr", MUTED, 9),
          at(5.4), txt(680, 322, "debug: password=Tr0ub4dor&3-stapl3", RED), "</g>"]
    b.append(packet(662, 602, 300, 5.8, 6.5, RED))

    # 4. Redaction, then the cleaned result goes back to the agent.
    b += [at(6.6), txt(376, 282, "✂ output redacted", YELLOW, 10.5, True), "</g>",
          at(6.6, 7.3), txt(376, 300, "password=Tr0ub4dor&3-st…", RED, 10.5), "</g>",
          at(7.3), txt(376, 300, "password=[REDACTED]", GREEN, 10.5), "</g>",
          at(7.3), txt(376, 316, "plain · base64 · url-encoded", MUTED, 9), "</g>"]
    b.append(packet(358, 298, 330, 7.6, 8.3, GREEN))
    res = ["< exit_code: 0", "  stdout: count 42", "  stderr: password=[REDACTED]"]
    for i, line in enumerate(res):
        b += [at(8.4 + i * 0.2), txt(52, 290 + i * 15, line, GREEN if i == 0 else TEXT), "</g>"]

    # Footers.
    b += [f'<rect x="44" y="352" width="238" height="24" rx="5" fill="{GREEN}" fill-opacity="0.12" '
          f'stroke="{GREEN}" stroke-opacity="0.6"/>',
          txt(56, 368, "secret values in context: 0", GREEN, 10.5, True),
          txt(376, 370, "◆ hash-chained · ML-KEM sealed", MUTED, 9.5),
          txt(680, 370, "the only place the secret exists", MUTED, 9.5)]
    b += [at(9.0), f'<rect x="44" y="352" width="238" height="24" rx="5" fill="none" stroke="{GREEN}" '
          f'stroke-width="2" filter="url(#glow)"><animate attributeName="stroke-opacity" values="1;0.2;1" '
          f'dur="1.2s" repeatCount="indefinite"/></rect></g>']
    return svg(W, H, "\n".join(b),
               "How Vault Invaders lets AI agents use credentials without seeing them: the agent asks "
               "run_with_secret with field names, the vault checks approval, allowlist and rate limit and "
               "audits, the secret goes only into the child process environment, and the output comes back "
               "with the secret redacted")


def main():
    for name, fn in [("hero.svg", hero), ("badges.svg", badges), ("demo.svg", demo), ("agents.svg", agents)]:
        p = OUT / name
        p.write_text(fn(), encoding="utf-8")
        print(f"wrote {p} ({p.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
