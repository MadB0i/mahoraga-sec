#!/usr/bin/env python3
"""Generate assets/mahoraga_banner.gif — dark-mode Mahoraga banner (Pillow).

1200x360 looping GIF: a rotating golden 8-spoked Dharma Wheel on the left,
clean terminal typography on the right cycling SCAN -> FINDING -> ADAPTING
-> PATCHED under the title MAHORAGA-4B // ADAPTIVE APPSEC.

Usage:
    python scripts/generate_banner.py [--out assets/mahoraga_banner.gif]
"""
from __future__ import annotations

import argparse
import math
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
W, H = 1200, 360
BG = (10, 10, 14)
GOLD = (255, 176, 0)
GOLD_BRIGHT = (255, 215, 94)
DIM = (138, 143, 152)
PHASES = ["SCAN", "FINDING", "ADAPTING", "PATCHED"]
PHASE_COLORS = {
    "SCAN": (125, 211, 252),
    "FINDING": (244, 63, 94),
    "ADAPTING": GOLD,
    "PATCHED": (52, 211, 153),
}
N_FRAMES = 48          # 12 frames per phase at 100ms = 4.8s loop
FRAME_MS = 100


def _font(size: int):
    from PIL import ImageFont

    for candidate in (
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\arialbd.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ):
        if os.path.exists(candidate):
            try:
                return ImageFont.truetype(candidate, size)
            except OSError:
                continue
    try:
        return ImageFont.load_default(size=size)  # Pillow >= 10
    except TypeError:
        return ImageFont.load_default()


def _draw_wheel(draw, cx: int, cy: int, radius: int, angle_deg: float) -> None:
    """Golden 8-spoked wheel with a bright marker spoke at `angle_deg`."""
    # Outer + inner rims
    draw.ellipse([cx - radius, cy - radius, cx + radius, cy + radius],
                 outline=GOLD, width=5)
    inner = int(radius * 0.82)
    draw.ellipse([cx - inner, cy - inner, cx + inner, cy + inner],
                 outline=(122, 90, 10), width=2)
    # 8 spokes; the spoke nearest the marker angle glows bright.
    for i in range(8):
        a = math.radians(angle_deg + i * 45)
        x2, y2 = cx + int(radius * math.cos(a)), cy + int(radius * math.sin(a))
        dist = min(abs(((angle_deg + i * 45) - angle_deg + 180) % 360 - 180), 999)
        width = 6 if dist < 1 else 3
        color = GOLD_BRIGHT if dist < 1 else GOLD
        draw.line([cx, cy, x2, y2], fill=color, width=width)
        # Rim node at each spoke end
        r = 7 if dist < 1 else 4
        draw.ellipse([x2 - r, y2 - r, x2 + r, y2 + r], fill=color)
    # Hub with center dot
    hub = int(radius * 0.22)
    draw.ellipse([cx - hub, cy - hub, cx + hub, cy + hub], outline=GOLD, width=4)
    draw.ellipse([cx - 5, cy - 5, cx + 5, cy + 5], fill=GOLD_BRIGHT)


def make_banner(out_path: Path) -> Path:
    from PIL import Image, ImageDraw

    title_font = _font(64)
    sub_font = _font(30)
    phase_font = _font(34)
    small_font = _font(22)
    frames: list[Image.Image] = []
    for f in range(N_FRAMES):
        img = Image.new("RGB", (W, H), BG)
        draw = ImageDraw.Draw(img)
        # Subtle border frame
        draw.rectangle([6, 6, W - 7, H - 7], outline=(58, 48, 16), width=2)
        # Left: rotating wheel (one full 45-degree spoke step per phase)
        angle = (f % 12) * (45 / 12)
        _draw_wheel(draw, 185, H // 2, 115, angle)
        # Right: typography
        x = 350
        draw.text((x, 62), "MAHORAGA-4B", font=title_font, fill=GOLD_BRIGHT)
        draw.text((x, 140), "// ADAPTIVE APPSEC", font=sub_font, fill=DIM)
        phase_idx = f // 12
        current = PHASES[phase_idx]
        # Phase cycle line with the active phase lit in its color
        line = " -> ".join(PHASES)
        draw.text((x, 205), line, font=phase_font, fill=(70, 74, 84))
        # Overlay active phase word in color at its measured offset
        prefix = " -> ".join(PHASES[:phase_idx])
        if prefix:
            prefix += " -> "
        pw = draw.textlength(prefix, font=phase_font)
        draw.text((x + pw, 205), current, font=phase_font,
                  fill=PHASE_COLORS[current])
        # Wheel-turn flash line
        step = phase_idx + 1
        draw.text((x, 278), f"WHEEL TURN {step}/4 // {current}",
                  font=small_font, fill=PHASE_COLORS[current])
        frames.append(img)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    frames[0].save(
        out_path, save_all=True, append_images=frames[1:],
        duration=FRAME_MS, loop=0, optimize=True,
    )
    return out_path


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default="assets/mahoraga_banner.gif")
    args = ap.parse_args()
    try:
        import PIL  # noqa: F401
    except ImportError:
        raise SystemExit("Pillow is required: pip install Pillow")
    out = make_banner(ROOT / args.out)
    print(f"Wrote {out} ({out.stat().st_size/1024:.0f} KB, {W}x{H}, {N_FRAMES} frames)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
