"""Erzeugt die Installer-Grafiken (Willkommen-Seite und Kopfzeile) im Nolden.Tech-Stil.

Aufruf: python make_installer_art.py <logo.png> <ausgabeordner>
"""
from __future__ import annotations

import random
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = Path(__file__).resolve().parents[2]
INTER = ROOT / "app" / "static" / "fonts" / "inter-latin-wght-normal.woff2"
MONO = ROOT / "app" / "static" / "fonts" / "jetbrains-mono-latin-wght-normal.woff2"
BG = (6, 16, 12)
GREEN = (65, 255, 138)
TEXT = (234, 255, 241)
MUTED = (155, 199, 172)


def font(path: Path, size: int, weight: int):
    try:
        f = ImageFont.truetype(str(path), size)
        try:
            f.set_variation_by_axes([weight])
        except Exception:
            pass
        return f
    except Exception:
        return ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", size)


def backdrop(w: int, h: int, glow_xy: tuple[float, float]) -> Image.Image:
    img = Image.new("RGB", (w, h), BG)
    glow = Image.new("RGB", (w, h), (0, 0, 0))
    d = ImageDraw.Draw(glow)
    gx, gy = glow_xy
    r = max(w, h) * 0.55
    d.ellipse((gx - r, gy - r, gx + r, gy + r), fill=(18, 70, 40))
    glow = glow.filter(ImageFilter.GaussianBlur(max(w, h) * 0.18))
    img = Image.blend(img, Image.eval(glow, lambda v: v), 0.55)
    # Matrix-Zeichen, sehr dezent
    d = ImageDraw.Draw(img)
    rnd = random.Random(42)
    f = font(MONO, 10, 400)
    for x in range(4, w, 12):
        for y in range(0, h, 13):
            if rnd.random() < 0.18:
                c = rnd.randint(28, 60)
                d.text((x, y), rnd.choice("01<>/#NEACON"), font=f, fill=(c // 3, c, c // 2))
    # Scanlines
    for y in range(0, h, 4):
        d.line((0, y, w, y), fill=(4, 11, 8))
    return img


def welcome(logo: Image.Image, out: Path) -> None:
    w, h = 164, 314
    img = backdrop(w, h, (w * 0.35, 0))
    d = ImageDraw.Draw(img)
    lg = logo.resize((96, 96), Image.LANCZOS)
    img.paste(lg, ((w - 96) // 2, 44), lg)
    f_title = font(INTER, 26, 800)
    tw = d.textlength("Neacon", font=f_title)
    d.text(((w - tw) / 2, 156), "Nea", font=f_title, fill=TEXT)
    d.text(((w - tw) / 2 + d.textlength("Nea", font=f_title), 156), "con", font=f_title, fill=GREEN)
    f_by = font(MONO, 10, 500)
    by = "by Nolden.Tech"
    d.text(((w - d.textlength(by, font=f_by)) / 2, 192), by, font=f_by, fill=MUTED)
    d.line((30, 222, w - 30, 222), fill=(30, 90, 55))
    f_small = font(MONO, 8, 600)
    for i, word in enumerate(["BAUEN", "TESTEN", "VERSTEHEN", "VERBESSERN"]):
        tw2 = d.textlength(word, font=f_small)
        d.text(((w - tw2) / 2, 234 + i * 14), word, font=f_small, fill=GREEN if i % 2 == 0 else MUTED)
    img.save(out, "BMP")


def header(logo: Image.Image, out: Path) -> None:
    w, h = 150, 57
    img = backdrop(w, h, (w * 0.8, h * 0.2))
    d = ImageDraw.Draw(img)
    lg = logo.resize((40, 40), Image.LANCZOS)
    img.paste(lg, (w - 48, 8), lg)
    f = font(INTER, 17, 800)
    d.text((10, 12), "Nea", font=f, fill=TEXT)
    d.text((10 + d.textlength("Nea", font=f), 12), "con", font=f, fill=GREEN)
    d.text((11, 34), "Nolden.Tech", font=font(MONO, 9, 500), fill=MUTED)
    img.save(out, "BMP")


if __name__ == "__main__":
    logo = Image.open(sys.argv[1]).convert("RGBA")
    outdir = Path(sys.argv[2])
    outdir.mkdir(parents=True, exist_ok=True)
    welcome(logo, outdir / "welcome.bmp")
    header(logo, outdir / "header.bmp")
