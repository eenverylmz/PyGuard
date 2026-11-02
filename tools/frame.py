#!/usr/bin/env python3
"""Put a screenshot on a 1200x1200 LinkedIn card: dark gradient, rounded corners, soft shadow, optional title.

    python tools/frame.py shot.png                      # writes shot_linkedin.png
    python tools/frame.py shot.png -o card.png --title "PyGuard 1.3.0"

Needs Pillow (requirements-dev.txt).
"""

import argparse
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

SIZE = 1200
MARGIN = 72
RADIUS = 20
TOP, BOTTOM = (24, 28, 48), (10, 12, 20)  # gradient colours, top to bottom
TITLE_COLOR = (236, 239, 247)
FONTS = ("DejaVuSans-Bold.ttf", "LiberationSans-Bold.ttf", "Arial Bold.ttf", "arialbd.ttf")


def gradient(size: int) -> Image.Image:
    column = Image.new("RGB", (1, size))
    for y in range(size):
        t = y / (size - 1)
        column.putpixel((0, y), tuple(round(a + (b - a) * t) for a, b in zip(TOP, BOTTOM)))
    return column.resize((size, size))


def font(px: int) -> ImageFont.ImageFont:
    for name in FONTS:
        try:
            return ImageFont.truetype(name, px)
        except OSError:
            continue
    return ImageFont.load_default(size=px)


def frame(shot: Image.Image, title: str = "") -> Image.Image:
    card = gradient(SIZE).convert("RGBA")
    draw = ImageDraw.Draw(card)
    title_h = 0
    if title:
        f = font(52)
        while draw.textlength(title, font=f) > SIZE - 2 * MARGIN and f.size > 24:  # shrink a long title to one line
            f = font(f.size - 2)
        # Font metrics, not the text's own box: every title sits at the same height whatever its letters
        ascent, descent = f.getmetrics()
        title_h = ascent + descent + MARGIN // 2

    # Fit the screenshot into the space left, never upscaling past 2x its own pixels
    box_w, box_h = SIZE - 2 * MARGIN, SIZE - 2 * MARGIN - title_h
    scale = min(box_w / shot.width, box_h / shot.height, 2.0)
    shot = shot.convert("RGBA").resize((round(shot.width * scale), round(shot.height * scale)), Image.LANCZOS)
    # With a title, title and shot sit at a fixed top so every card in a series lines up;
    # without one the shot is centred
    top = MARGIN if title else (SIZE - shot.height) // 2
    if title:
        draw.text(((SIZE - draw.textlength(title, font=f)) / 2, top), title, font=f, fill=TITLE_COLOR, anchor="la")
    x = (SIZE - shot.width) // 2
    y = top + title_h

    mask = Image.new("L", shot.size, 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, *shot.size), RADIUS, fill=255)

    shadow = Image.new("RGBA", card.size, (0, 0, 0, 0))
    ImageDraw.Draw(shadow).rounded_rectangle((x, y + 12, x + shot.width, y + 12 + shot.height), RADIUS, fill=(0, 0, 0, 150))
    card = Image.alpha_composite(card, shadow.filter(ImageFilter.GaussianBlur(24)))
    card.paste(shot, (x, y), mask)
    return card.convert("RGB")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("screenshot", type=Path)
    parser.add_argument("-o", "--output", type=Path, help="default: <screenshot>_linkedin.png")
    parser.add_argument("--title", default="", help="optional text above the screenshot")
    args = parser.parse_args()

    out = args.output or args.screenshot.with_name(args.screenshot.stem + "_linkedin.png")
    with Image.open(args.screenshot) as shot:
        frame(shot, args.title).save(out)
    print(out)


if __name__ == "__main__":
    main()
