"""Image captcha generator for the verification bot."""
from __future__ import annotations

import functools
import io
import math
import random
import secrets

from PIL import Image, ImageDraw, ImageFilter, ImageFont

# Left out on purpose: 0/O, 1/I/L/7, 2/Z, 5/S, 8/B. People mix those up, and a tilted 7 reads as 1.
ALPHABET = "ACDEFGHJKMNPQRTUVWXY3469"

WIDTH, HEIGHT = 340, 120
_FONT_CANDIDATES = (
    "DejaVuSans-Bold.ttf",
    "arialbd.ttf",
    "Arial Bold.ttf",
    "LiberationSans-Bold.ttf",
    "verdanab.ttf",
)


def generate_code(length: int = 6) -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(length))


@functools.lru_cache(maxsize=4)
def _font(size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for name in _FONT_CANDIDATES:
        try:
            return ImageFont.truetype(name, size)
        except (OSError, ImportError):
            continue
    try:
        return ImageFont.load_default(size=size)
    except (OSError, ImportError, TypeError):
        return ImageFont.load_default()  # bitmap font; Pillow built without FreeType


def has_vector_font() -> bool:
    return isinstance(_font(58), ImageFont.FreeTypeFont)


def _glyph_tile(ch: str, font, color: tuple[int, int, int, int]) -> Image.Image:
    tile = Image.new("RGBA", (90, 100), (0, 0, 0, 0))
    if isinstance(font, ImageFont.FreeTypeFont):
        ImageDraw.Draw(tile).text((45, 50), ch, font=font, fill=color, anchor="mm")
        return tile
    # Bitmap fallback: draw small, then scale up blocky.
    small = Image.new("RGBA", (14, 16), (0, 0, 0, 0))
    ImageDraw.Draw(small).text((3, 2), ch, font=font, fill=color)
    big = small.resize((63, 72), Image.NEAREST)
    tile.paste(big, (14, 14), big)
    return tile


def _dark(rng: random.Random) -> tuple[int, int, int]:
    return (rng.randint(10, 110), rng.randint(10, 110), rng.randint(10, 110))


def _light(rng: random.Random) -> tuple[int, int, int]:
    return (rng.randint(200, 245), rng.randint(200, 245), rng.randint(200, 245))


def render(code: str) -> bytes:
    """Draw the code as a distorted PNG and return the file bytes."""
    rng = random.Random(secrets.randbits(64))
    img = Image.new("RGB", (WIDTH, HEIGHT), _light(rng))
    draw = ImageDraw.Draw(img)

    # Background clutter so the glyphs don't sit on a flat color.
    for _ in range(14):
        x0, y0 = rng.randint(-40, WIDTH), rng.randint(-40, HEIGHT)
        r = rng.randint(10, 45)
        draw.ellipse((x0, y0, x0 + r, y0 + r), outline=_light(rng), width=2)

    font = _font(58)
    slot = (WIDTH - 30) / len(code)
    for i, ch in enumerate(code):
        tile = _glyph_tile(ch, font, _dark(rng) + (255,))
        tile = tile.rotate(rng.uniform(-32, 32), resample=Image.BICUBIC, expand=True)
        x = int(15 + i * slot + slot / 2 - tile.width / 2 + rng.randint(-5, 5))
        y = int(HEIGHT / 2 - tile.height / 2 + rng.randint(-10, 10))
        img.paste(tile, (x, y), tile)

    # Wavy strike-through lines across the glyphs.
    for _ in range(3):
        amp = rng.uniform(8, 22)
        freq = rng.uniform(0.015, 0.04)
        phase = rng.uniform(0, math.tau)
        base = rng.uniform(HEIGHT * 0.3, HEIGHT * 0.7)
        pts = [(x, base + amp * math.sin(freq * x + phase)) for x in range(0, WIDTH + 1, 4)]
        draw.line(pts, fill=_dark(rng), width=rng.randint(2, 3))

    for _ in range(220):
        draw.point((rng.randrange(WIDTH), rng.randrange(HEIGHT)), fill=_dark(rng))

    img = img.filter(ImageFilter.SMOOTH)
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


def normalize(answer: str) -> str:
    return "".join(answer.split()).upper()
