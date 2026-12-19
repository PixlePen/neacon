"""Erzeugt aus dem 32-px-Originallogo ein mehrstufiges Windows-Icon.

Kleine Größen (16–32 px) stammen direkt aus dem Original. Für große Größen
werden Kreis, Leuchtring und Schriftzug vektoriell neu gezeichnet und nur das
Emblem aus dem Original hochskaliert – so bleibt das Logo erkennbar und wirkt
trotzdem scharf. Liegt ``logo_master.png`` (≥ 256 px) neben diesem Skript, wird
stattdessen diese Vorlage für alle Größen verwendet.

Aufruf: python make_icon.py <quelle.ico> <ziel.ico> <ziel-logo.png>
"""
from __future__ import annotations

import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

HERE = Path(__file__).resolve().parent
FONT_CANDIDATES = [
    HERE.parent.parent / "app" / "static" / "fonts" / "jetbrains-mono-latin-wght-normal.woff2",
    Path("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"),
]


def _font(size: int):
    for cand in FONT_CANDIDATES:
        try:
            font = ImageFont.truetype(str(cand), size)
            try:
                font.set_variation_by_axes([800])
            except Exception:
                pass
            return font
        except Exception:
            continue
    return ImageFont.load_default()


def render_large(src: Image.Image, size: int = 1024) -> Image.Image:
    s = size / 32.0
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    # Leuchtring (Glow)
    glow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    pad = int(0.6 * s)
    gd.ellipse((pad, pad, size - pad, size - pad), outline=(65, 255, 138, 200), width=int(1.4 * s))
    glow = glow.filter(ImageFilter.GaussianBlur(0.9 * s))
    img.alpha_composite(glow)
    d = ImageDraw.Draw(img)
    # Scheibe
    inner = int(1.3 * s)
    d.ellipse((inner, inner, size - inner, size - inner), fill=(0, 9, 4, 255))
    d.ellipse((inner, inner, size - inner, size - inner), outline=(32, 128, 58, 255), width=max(2, int(0.55 * s)))
    # Emblem aus dem Original (Zeilen 7–18, Spalten 9–21)
    # Bewusst pixelig (NEAREST) – passt zum Matrix-/Terminal-Look von Nolden.Tech.
    raw = src.crop((9, 7, 21, 18))
    px = raw.load()
    for y in range(raw.height):
        for x in range(raw.width):
            r, g, b, a = px[x, y]
            # Kontrast anheben: dunkle Pixel bleiben dunkel, grüne leuchten.
            k = max(0.0, (g - 30) / 80.0)
            px[x, y] = (int(min(255, 65 * k)), int(min(255, 255 * k)), int(min(255, 138 * k)), a)
    crop = raw.resize((int(12 * s), int(11 * s)), Image.NEAREST)
    gap = ImageDraw.Draw(crop)
    cell = int(s)
    for i in range(0, crop.width + 1, cell):
        gap.line((i, 0, i, crop.height), fill=(0, 9, 4, 255), width=max(1, cell // 10))
    for j in range(0, crop.height + 1, cell):
        gap.line((0, j, crop.width, j), fill=(0, 9, 4, 255), width=max(1, cell // 10))
    glow_e = crop.filter(ImageFilter.GaussianBlur(0.6 * s))
    off = (int(10 * s), int(6.6 * s))
    img.alpha_composite(glow_e, off)
    img.alpha_composite(crop, off)
    # Schriftzug
    text = "NOLDEN.TECH"
    font = _font(int(2.3 * s))
    w = d.textlength(text, font=font)
    d.text(((size - w) / 2, 19.0 * s), text, font=font, fill=(52, 190, 92, 255))
    return img


def build(src_ico: Path, out_ico: Path, out_png: Path) -> None:
    src = Image.open(src_ico).convert("RGBA")
    master_file = HERE / "logo_master.png"
    if master_file.exists():
        master = Image.open(master_file).convert("RGBA")
        frames = {n: master.resize((n, n), Image.LANCZOS) for n in (16, 24, 32, 48, 64, 128, 256)}
        large = master
    else:
        large = render_large(src)
        frames = {16: src.resize((16, 16), Image.LANCZOS), 24: src.resize((24, 24), Image.LANCZOS), 32: src}
        for n in (48, 64, 128, 256):
            frames[n] = large.resize((n, n), Image.LANCZOS)
    out_ico.parent.mkdir(parents=True, exist_ok=True)
    frames[256].save(out_ico, format="ICO", sizes=[(n, n) for n in sorted(frames)], append_images=[frames[n] for n in sorted(frames) if n != 256])
    large.resize((256, 256), Image.LANCZOS).save(out_png)


if __name__ == "__main__":
    build(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]))
