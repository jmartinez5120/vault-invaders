# SPDX-License-Identifier: MIT
# Copyright (c) 2026 John Robert Martinez
"""Render docs/assets/social-preview.png (1280x640, GitHub's social preview size).

Dev-only helper; needs Pillow (`pip install pillow`) and the macOS system fonts
Menlo and SF Mono. Run from the repository root:

    python docs/assets/make_social_preview.py
"""
import random
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

W, H = 1280, 640
S = 2  # supersample, downscaled at the end for smooth text
OUT = Path(__file__).resolve().parent / "social-preview.png"

BG = (4, 8, 10)
GREEN = (57, 255, 106)
GREEN_DIM = (30, 120, 60)
CYAN = (70, 220, 255)
YELLOW = (255, 214, 64)
RED = (255, 80, 90)
TEXT = (205, 225, 212)
MUTED = (110, 140, 120)

MENLO = "/System/Library/Fonts/Menlo.ttc"
SFMONO = "/System/Library/Fonts/SFNSMono.ttf"

# An original pixel creature: a padlock with eyes, a keyhole mouth and legs.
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


def font(path, size, index=0):
    return ImageFont.truetype(path, size * S, index=index)


def px(v):
    return int(v * S)


def glow(base, layer, radius, strength=1):
    blurred = layer.filter(ImageFilter.GaussianBlur(px(radius)))
    for _ in range(strength):
        base.alpha_composite(blurred)
    base.alpha_composite(layer)


def main():
    rnd = random.Random(1978)
    img = Image.new("RGBA", (px(W), px(H)), BG + (255,))
    d = ImageDraw.Draw(img)

    # Soft green nebula behind the sprite.
    neb = Image.new("RGBA", img.size, (0, 0, 0, 0))
    ImageDraw.Draw(neb).ellipse([px(-80), px(60), px(560), px(620)], fill=(20, 90, 45, 90))
    img.alpha_composite(neb.filter(ImageFilter.GaussianBlur(px(110))))

    # Starfield.
    for _ in range(170):
        x, y = rnd.uniform(0, W), rnd.uniform(0, H)
        r = rnd.choice([0.8, 0.8, 1.1, 1.6])
        c = rnd.choice([(255, 255, 255), (180, 220, 255), (200, 255, 210)])
        a = rnd.randint(70, 220)
        d.ellipse([px(x - r), px(y - r), px(x + r), px(y + r)], fill=c + (a,))

    # Pixel sprite with glow.
    cell = 20
    sx, sy = 120, 150
    spr = Image.new("RGBA", img.size, (0, 0, 0, 0))
    sd = ImageDraw.Draw(spr)
    for row, line in enumerate(SPRITE):
        for col, ch in enumerate(line):
            if ch == "X":
                x0, y0 = sx + col * cell, sy + row * cell
                sd.rectangle([px(x0), px(y0), px(x0 + cell - 2), px(y0 + cell - 2)], fill=GREEN + (255,))
    glow(img, spr, 14, 2)

    # Shots rising from the sprite, and a stray red one coming down.
    shots = Image.new("RGBA", img.size, (0, 0, 0, 0))
    hd = ImageDraw.Draw(shots)
    for x, y, c in [(240, 92, YELLOW), (240, 50, YELLOW), (372, 70, RED)]:
        hd.rectangle([px(x), px(y), px(x + 6), px(y + 22)], fill=c + (255,))
    glow(img, shots, 6)

    # Arcade ground line.
    d.rectangle([px(80), px(482), px(440), px(485)], fill=GREEN_DIM + (255,))

    # Title.
    title = Image.new("RGBA", img.size, (0, 0, 0, 0))
    td = ImageDraw.Draw(title)
    tf = font(MENLO, 104, index=1)
    tx = 500
    td.text((px(tx), px(92)), "VAULT", font=tf, fill=GREEN + (255,))
    td.text((px(tx), px(200)), "INVADERS", font=tf, fill=GREEN + (255,))
    glow(img, title, 16, 1)

    d = ImageDraw.Draw(img)
    d.text((px(tx + 4), px(332)), "Terminal password manager.", font=font(SFMONO, 30), fill=TEXT)
    d.text((px(tx + 4), px(372)), "Arcade UI. Serious crypto.", font=font(SFMONO, 30), fill=TEXT)

    # Feature chips, drawn on their own layer so the translucent fill blends.
    chips = Image.new("RGBA", img.size, (0, 0, 0, 0))
    cd = ImageDraw.Draw(chips)
    chip_font = font(SFMONO, 16)
    x, y = tx + 4, 440
    for label, c in [("ARGON2ID", GREEN), ("AES-256 + CHACHA20", GREEN), ("ML-KEM-1024", CYAN),
                     ("OFFLINE", YELLOW), ("MCP AGENTS", CYAN)]:
        w = cd.textlength(label, font=chip_font) / S + 26
        cd.rounded_rectangle([px(x), px(y), px(x + w), px(y + 34)], radius=px(8),
                             outline=c + (255,), width=px(2), fill=c + (28,))
        cd.text((px(x + 13), px(y + 8)), label, font=chip_font, fill=c + (255,))
        x += w + 12
    img.alpha_composite(chips)
    d = ImageDraw.Draw(img)

    # Prompt and footer.
    pf = font(MENLO, 26, index=1)
    d.text((px(84), px(532)), "$ invade", font=pf, fill=GREEN)
    cw = d.textlength("$ invade ", font=pf) / S
    d.rectangle([px(84 + cw), px(536), px(84 + cw + 15), px(564)], fill=GREEN)
    d.text((px(tx + 4), px(508)), "MIT  ·  Python 3.10+  ·  macOS & Linux",
           font=font(SFMONO, 20), fill=MUTED)

    # CRT scanlines.
    lines = Image.new("RGBA", img.size, (0, 0, 0, 0))
    ld = ImageDraw.Draw(lines)
    for yy in range(0, px(H), px(4)):
        ld.rectangle([0, yy, px(W), yy + S - 1], fill=(0, 0, 0, 38))
    img.alpha_composite(lines)

    img = img.resize((W, H), Image.LANCZOS).convert("RGB")
    img.save(OUT, optimize=True)
    print(f"wrote {OUT} ({OUT.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
