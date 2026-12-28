#!/usr/bin/env python3
"""Render captured terminal output (with ANSI colors) to PNG screenshots."""
import re
import sys

import pyte
from PIL import Image, ImageDraw, ImageFont

FONT_PATH = "/usr/share/fonts/google-noto/NotoSansMono-CondensedMedium.ttf"
FONT = ImageFont.truetype(FONT_PATH, 15)
BOLD_FONT = ImageFont.truetype("/usr/share/fonts/google-noto/NotoSansMono-SemiCondensedLight.ttf", 15)

CHAR_W = 9
CHAR_H = 19
PAD = 16
BG = (12, 12, 14)


def render(raw_text: str, out_path: str, cols: int = 100, lines: int = 30) -> None:
    screen = pyte.Screen(cols, lines)
    stream = pyte.Stream(screen)
    stream.feed(raw_text)

    width = cols * CHAR_W + PAD * 2
    height = lines * CHAR_H + PAD * 2
    image = Image.new("RGB", (width, height), BG)
    draw = ImageDraw.Draw(image)

    basic_colors = {
        "default": (218, 218, 218),
        "black": (40, 40, 40), "red": (255, 90, 90), "green": (120, 220, 120),
        "brown": (240, 200, 100), "blue": (130, 160, 255), "magenta": (240, 130, 240),
        "cyan": (110, 220, 230), "white": (235, 235, 235),
        "bright_black": (110, 110, 110), "bright_red": (255, 110, 110),
        "bright_green": (140, 240, 140), "bright_brown": (255, 220, 120),
        "bright_blue": (150, 180, 255), "bright_magenta": (255, 150, 255),
        "bright_cyan": (130, 240, 250), "bright_white": (255, 255, 255),
    }

    for y in range(lines):
        line = screen.display[y]
        x = 0
        while x < len(line):
            char_data = screen.buffer[y][x]
            char = line[x]
            fg_name = getattr(char_data, "fg", "default") if char_data else "default"
            bold = bool(char_data and getattr(char_data, "bold", False))
            if fg_name not in basic_colors:
                fg_name = "default"
            color = basic_colors[fg_name]
            font = BOLD_FONT if bold else FONT
            draw.text((PAD + x * CHAR_W, PAD + y * CHAR_H), char, font=font, fill=color)
            x += 1

    image.save(out_path)
    print(f"saved {out_path} ({width}x{height})")


if __name__ == "__main__":
    raw = open(sys.argv[1]).read()
    # strip \r and cursor-movement sequences pyte cannot use
    raw = raw.replace("\r\n", "\n").replace("\r", "")
    render(raw, sys.argv[2], cols=int(sys.argv[3]) if len(sys.argv) > 3 else 100,
           lines=int(sys.argv[4]) if len(sys.argv) > 4 else 30)
