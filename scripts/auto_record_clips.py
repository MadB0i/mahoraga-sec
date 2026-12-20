#!/usr/bin/env python3
"""Headless 1080p terminal clip recorder — no OBS, no VHS binary needed.

Renders crisp 1920x1080 dark-obsidian (#0B0E14) frames straight from the
live token stream of cli/mahoraga_cli.py (single shared wheel/status state),
with a golden 8-spoke wheel, phase-colored progress bar, terminal chrome,
and a subtle dark-gold vignette. Output (30 FPS MP4):
  clips/clip1_wheel_scan.mp4    command + SCAN -> FINDING -> ADAPTING
  clips/clip2_patch_lock.mp4    PATCHED + PHENOMENON ADAPTED badge + diff
  clips/clip3_zero_fp.mp4       safe snippet -> SCAN -> VERIFY -> CLEAN + CTA
plus a <=8 MB 1080px-wide loop GIF for the docs:
  assets/mahoraga_live_demo.gif

Usage:
    python scripts/auto_record_clips.py --mock   # offline canned stream
    python scripts/auto_record_clips.py          # live Ollama stream
Requires Pillow + imageio[ffmpeg] (pip install imageio imageio-ffmpeg).
"""
from __future__ import annotations

import argparse
import importlib.util
import sys
import time
import unicodedata
from pathlib import Path

import httpx
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
W, H, FPS = 1920, 1080, 30
BG = (11, 14, 20)                 # #0B0E14 obsidian
PANEL = (15, 19, 28)
CHROME = (17, 22, 32)
GOLD = (255, 176, 0)
GOLD_BRIGHT = (255, 215, 94)
GOLD_DARK = (122, 90, 10)
TEXT = (226, 232, 240)
DIM = (139, 146, 160)
FAINT = (90, 98, 112)
EMERALD = (52, 211, 153)
CTA_TEXT = "$ ollama run hf.co/MadB0i/Mahoraga-4B-Sec-Distill-GGUF:Q4_K_M"

FONT_CANDIDATES = [
    r"C:\Windows\Fonts\CascadiaMono.ttf",
    r"C:\Windows\Fonts\consola.ttf",
    r"C:\Windows\Fonts\consolab.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
]


def _load_font(size: int) -> ImageFont.FreeTypeFont:
    for cand in FONT_CANDIDATES:
        p = Path(cand)
        if p.exists():
            try:
                return ImageFont.truetype(str(p), size)
            except OSError:
                continue
    try:
        return ImageFont.load_default(size=size)  # Pillow >= 10
    except TypeError:
        return ImageFont.load_default()


def _rgb(style: str, fallback=(255, 176, 0)):
    """'#ffb000' -> (255, 176, 0); tolerates rich style prefixes."""
    token = style.split()[-1] if style else ""
    if token.startswith("#") and len(token) == 7:
        try:
            return tuple(int(token[i:i + 2], 16) for i in (1, 3, 5))
        except ValueError:
            return fallback
    return fallback


def _load_module(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cli = _load_module("mahoraga_cli", "cli/mahoraga_cli.py")
showcase = _load_module("showcase_demo", "scripts/showcase_demo.py")


class TerminalRenderer:
    def __init__(self) -> None:
        self.font = _load_font(28)
        self.font_sm = _load_font(23)
        self.font_lg = _load_font(34)
        self.emblem_font = _load_font(32)
        probe = ImageDraw.Draw(Image.new("RGB", (8, 8)))
        self.char_w = max(8.0, probe.textlength("M", font=self.font))
        self.x0, self.x1 = 104, W - 104
        self.cols = max(40, int((self.x1 - self.x0) / self.char_w))
        self.base = self._make_background()

    # -- static chrome -----------------------------------------------------
    def _make_background(self) -> Image.Image:
        img = Image.new("RGB", (W, H), BG)
        # Dark-gold vignette: nested translucent gold-dark frames toward edges.
        overlay = Image.new("RGBA", (W, H), (0, 0, 0, 0))
        od = ImageDraw.Draw(overlay)
        for i in range(46):
            inset = i * 5
            alpha = max(0, 84 - i * 2)
            od.rectangle([inset, inset, W - inset, H - inset],
                         outline=(122, 90, 10, alpha), width=5)
        img = Image.alpha_composite(img.convert("RGBA"), overlay).convert("RGB")
        d = ImageDraw.Draw(img)
        # Window + chrome bar
        d.rounded_rectangle([56, 56, W - 56, H - 56], radius=18,
                            fill=PANEL, outline=GOLD_DARK, width=2)
        d.rectangle([58, 58, W - 59, 118], fill=CHROME)
        for i, color in enumerate([(255, 95, 87), (254, 188, 46), (40, 200, 64)]):
            cx = 96 + i * 40
            d.ellipse([cx - 10, 78, cx + 10, 98], fill=color)
        title = "MAHORAGA-4B // 2.5 GB LOCAL APPSEC"
        tw = d.textlength(title, font=self.font_sm)
        d.text(((W - tw) / 2, 74), title, font=self.font_sm, fill=(201, 172, 96))
        return img

    # -- helpers ------------------------------------------------------------
    @staticmethod
    def _plain_glyphs(text: str) -> str:
        """Map characters the mono font lacks to safe stand-ins.

        Non-ASCII decimal digits (e.g. Arabic-Indic ٠ U+0660) become ASCII
        digits; typographic punctuation/arrows/bars pass through; anything
        else becomes '?' instead of rendering as a tofu box.
        """
        keep = "—–‘’“”…•→←↑↓█░▒▓"
        out: list[str] = []
        for ch in text:
            cp = ord(ch)
            if cp < 0x80 or 0xA0 <= cp <= 0xFF or ch in keep:
                out.append(ch)
            elif ch.isdigit():
                try:
                    out.append(str(unicodedata.decimal(ch)))
                except (TypeError, ValueError):
                    out.append("?")
            else:
                out.append("?")
        return "".join(out)

    def _wrap(self, text: str, cols: int | None = None) -> list[str]:
        cols = cols or self.cols
        out: list[str] = []
        for raw in self._plain_glyphs(text).splitlines():
            if raw.strip().startswith("```"):
                continue  # hide markdown fences; keep the code inside them
            s = raw.replace("**", "").expandtabs(4)
            if not s:
                out.append("")
                continue
            while len(s) > cols:
                cut = s.rfind(" ", 0, cols + 1)
                cut = cut if cut > cols // 3 else cols
                out.append(s[:cut])
                s = s[cut:].lstrip()
            out.append(s)
        return out

    def _text(self, d, x, y, s, font, fill):
        d.text((x, y), s, font=font, fill=fill)
        return y + int(font.size * 1.45) + 4

    # -- one frame -----------------------------------------------------------
    def draw(self, *, command_typed: str, buffer: str, frame_no: int,
             act_label: str = "", done: bool = False,
             badge: str | None = None, cta: bool = False) -> Image.Image:
        img = self.base.copy()
        d = ImageDraw.Draw(img)
        phase, k, n, think, final, thinking_done = cli.wheel_state(buffer)
        marks = cli.WHEEL_RE.findall(buffer)
        if marks:  # last marker wins (CLEAN verdicts must not read as PATCHED)
            phase = marks[-1][2]
        y = 146
        if act_label:
            y = self._text(d, self.x0, y, act_label, self.font_sm, GOLD)
        # Command line with block cursor while typing
        cursor = "▌" if not buffer else ""
        y = self._text(d, self.x0, y, "$ " + command_typed + cursor,
                       self.font, GOLD_BRIGHT if command_typed else TEXT)
        y += 6
        # 8-spoke golden wheel emblem inline-left of the header (marker
        # spoke rotates with frame_no). Glyphs ☸/✦ are absent from Cascadia
        # Mono/Consolas — map to safe ASCII stand-ins ('*' spoke, 'O' hub).
        glyph_map = {"☸": "O", "✦": "*"}
        emblem = cli.wheel_emblem(frame_no // 4, done=done).plain.splitlines()
        emblem_h = 0
        ey = y
        for ln in emblem:
            x = self.x0
            for raw_ch in ln:
                ch = glyph_map.get(raw_ch, raw_ch)
                fill = GOLD_BRIGHT if raw_ch == "✦" else (GOLD if ch.strip() else TEXT)
                d.text((x, ey), ch, font=self.emblem_font, fill=fill)
                x += d.textlength(ch, font=self.emblem_font)
            ey += int(self.emblem_font.size * 1.05)
            emblem_h = ey - y
        # Header + flash beside the emblem (last marker wins for the phase,
        # so CLEAN verdicts never read as PATCHED).
        label_phase = phase if marks else ("PATCHED" if done else phase)
        header = f"MAHORAGA-4B · mahoraga-4b · {label_phase}"
        hy = self._text(d, self.x0 + 190, y, header, self.font,
                        _rgb(cli.PHASE_STYLES.get(label_phase, "#ffb000")))
        if marks:
            mk, mn, mph = marks[-1]
            hy = self._text(d, self.x0 + 190, hy, f"* WHEEL TURN {mk}/{mn} // {mph}",
                            self.font_sm, GOLD_BRIGHT)
        y += max(emblem_h, hy - y) + 8
        # Phase segments bar
        phases = (["SCAN", "VERIFY", "CLEAN"] if any(p == "CLEAN" for _, _, p in marks)
                  else list(cli.PHASES))
        cur_idx = phases.index(phase) if phase in phases else 0
        x = self.x0
        for i, ph in enumerate(phases):
            label = f" {ph} "
            w = d.textlength(label, font=self.font_sm)
            color = _rgb(cli.PHASE_STYLES.get(ph, "#ffb000"))
            if i == cur_idx:
                d.rounded_rectangle([x, y, x + w, y + 34], radius=7, fill=color)
                d.text((x + 8, y + 3), ph, font=self.font_sm, fill=(8, 10, 14))
            else:
                d.text((x + 8, y + 3), ph, font=self.font_sm,
                       fill=color if i < cur_idx else FAINT)
            x += w + 10
            if i < len(phases) - 1:
                d.text((x, y + 3), "→", font=self.font_sm, fill=FAINT)
                x += 30
        y += 44
        filled = cur_idx + 1
        blocks = "█" * filled + "░" * (len(phases) - filled)
        y = self._text(d, self.x0, y, f"{blocks}  {filled}/{len(phases)} phases adapted",
                       self.font_sm, _rgb(cli.PHASE_STYLES.get(phase, "#ffb000")))
        d.line([self.x0, y, self.x1, y], fill=GOLD_DARK, width=2)
        y += 14
        # Body: dimmed trace, then clean final output
        body_bottom = H - 168 if (badge or cta) else H - 96
        if think.strip():
            y = self._text(d, self.x0, y, "‹think› trace (dimmed)", self.font_sm, FAINT)
            # Once the final answer exists, show only the last Wheel-Turn
            # step so the patched code block fits above the badge zone.
            wrapped = self._wrap(think.strip())
            if final.strip():
                last_step = max((i for i, ln in enumerate(wrapped)
                                   if "[Wheel Turn" in ln), default=0)
                shown = wrapped[last_step:]
            else:
                shown = wrapped[-9:]
            for ln in shown:
                if y > body_bottom - 40:
                    break
                y = self._text(d, self.x0, y, "  " + ln, self.font_sm, DIM)
        if final.strip():
            y += 4
            final_lines = self._wrap(final.strip())[-16:]
            final_font = self.font_sm if len(final_lines) > 5 else self.font
            for ln in final_lines:
                if y > body_bottom - 40:
                    break
                y = self._text(d, self.x0, y, ln, final_font,
                               FAINT if ln.strip().startswith("```") else TEXT)
        if not think.strip() and not final.strip() and buffer:
            self._text(d, self.x0, y, buffer.strip()[-120:], self.font_sm, DIM)
        # Badge / CTA zones
        if badge:
            badge = badge.replace("✦", "*")
            bw = d.textlength(badge, font=self.font_lg)
            d.rounded_rectangle([(W - bw) / 2 - 28, H - 150, (W + bw) / 2 + 28, H - 92],
                                radius=14, outline=EMERALD, width=3)
            d.text(((W - bw) / 2, H - 136), badge, font=self.font_lg, fill=EMERALD)
        if cta:
            d.text((self.x0, H - 96), CTA_TEXT, font=self.font_sm, fill=GOLD_BRIGHT)
        return img


def _chunks(text: str, size: int = 6) -> list[str]:
    return [text[i:i + size] for i in range(0, len(text), size)]


def build_clip_frames(renderer: TerminalRenderer, *, command: str,
                      chunks: list[str], typing_frames: int, stream_frames: int,
                      hold_frames: int, act_label: str = "",
                      start_buffer: str = "", badge: str | None = None,
                      cta: bool = False) -> list[Image.Image]:
    frames: list[Image.Image] = []
    frame_no = 0
    total_typed = max(1, typing_frames)
    for i in range(typing_frames):
        n_chars = int(len(command) * (i + 1) / total_typed)
        frames.append(renderer.draw(
            command_typed=command[:n_chars], buffer=start_buffer,
            frame_no=frame_no, act_label=act_label, badge=None))
        frame_no += 1
    for f in range(stream_frames):
        upto = int(len(chunks) * (f + 1) / max(1, stream_frames))
        buf = start_buffer + "".join(chunks[:upto])
        is_last = f == stream_frames - 1
        frames.append(renderer.draw(
            command_typed=command, buffer=buf, frame_no=frame_no,
            act_label=act_label, done=is_last and badge is not None,
            badge=badge if is_last else None,
            cta=cta and is_last))
        frame_no += 1
    full = start_buffer + "".join(chunks)
    for _ in range(hold_frames):
        frames.append(renderer.draw(
            command_typed=command, buffer=full, frame_no=frame_no,
            act_label=act_label, done=True, badge=badge, cta=cta))
        frame_no += 1
    return frames


def _save_mp4(frames: list[Image.Image], path: Path) -> Path:
    import imageio.v2 as imageio

    path.parent.mkdir(parents=True, exist_ok=True)
    writer = imageio.get_writer(str(path), fps=FPS, codec="libx264",
                                quality=8, macro_block_size=None)
    try:
        for fr in frames:
            writer.append_data(_to_array(fr))
    finally:
        writer.close()
    return path


def _to_array(img: Image.Image):
    import numpy as np
    return np.asarray(img)


def _save_gif(frame_groups: list[list[Image.Image]], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    # 12–15 FPS @1080px wide, palette-quantized; step up sampling until <8MB.
    for step, colors in ((2, 128), (3, 128), (3, 96), (4, 96)):
        picked: list[Image.Image] = []
        for group in frame_groups:
            picked.extend(group[::step])
        small = [fr.resize((1080, 608), Image.LANCZOS).convert(
            "P", palette=Image.ADAPTIVE, colors=colors) for fr in picked]
        small[0].save(path, save_all=True, append_images=small[1:],
                      duration=1000 // 15 if step == 2 else 1000 // 12,
                      loop=0, optimize=True)
        if path.stat().st_size < 8 * 1024 * 1024:
            break
    return path


def _collect_live_chunks(args) -> tuple[list[str], list[str]]:
    """Stream real Ollama tokens for Act 1 (demo_vuln.py) and Act 2 (safe)."""
    demo = (ROOT / "examples/demo_vuln.py").read_text(encoding="utf-8")
    act1_prompt = (f"Audit the following file for defensive security issues and patch it:\n\n```python\n{demo}\n```")
    acts = []
    with httpx.Client(timeout=600) as client:
        stream_fn = cli.stream_ollama if args_backend(args) == "ollama" else cli.stream_openai
        for prompt in (act1_prompt, showcase.SAFE_SNIPPET):
            msgs = [{"role": "system", "content": cli.SYSTEM_PROMPT},
                    {"role": "user", "content": prompt}]
            acts.append(list(stream_fn(client, args.host, args.model, msgs)))
    return acts


def args_backend(args) -> str:
    return getattr(args, "backend", "ollama")


def _split_act1(chunks: list[str]) -> tuple[list[str], str, list[str]]:
    """(clip1 chunks, start_buffer_for_clip2, clip2 chunks) split before PATCHED.

    Clip 2's starting buffer is the tail of Clip 1's text, so its streamed
    buffer (start + post chunks) reconstructs the full reply exactly.
    """
    text = "".join(chunks)
    starts = [m.start() for m in cli.WHEEL_RE.finditer(text)]
    idx = starts[-1] if len(starts) >= 2 else -1
    if idx <= 0:
        return chunks, "", []
    pre, post = text[:idx], text[idx:]
    return _chunks(pre), "<think>\n" + pre[-600:], _chunks(post)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mock", action="store_true",
                    help="offline canned stream (showcase_demo mock acts)")
    ap.add_argument("--host", default="http://localhost:11434")
    ap.add_argument("--backend", choices=["ollama", "openai"], default="ollama")
    ap.add_argument("--model", default="hf.co/MadB0i/Mahoraga-4B-Sec-Distill-GGUF:Q4_K_M")
    ap.add_argument("--clips-dir", default="clips")
    ap.add_argument("--gif", default="assets/mahoraga_live_demo.gif")
    args = ap.parse_args()

    t0 = time.time()
    try:
        if args.mock:
            print("collecting mock token stream (showcase_demo canned acts) ...")
            act1_chunks = _chunks(showcase.MOCK_ACT1)
            act2_chunks = _chunks(showcase.MOCK_ACT2)
        else:
            print(f"collecting live token stream from {args.host} ({args.backend}) ...")
            act1_chunks, act2_chunks = _collect_live_chunks(args)
            if not act1_chunks or not act2_chunks:
                print("ERROR: live stream returned no tokens — is Ollama running "
                      "with the model pulled? Try --mock for an offline render.",
                      file=sys.stderr)
                return 2
    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    clip1_chunks, start2, clip2_chunks = _split_act1(act1_chunks)
    if not clip2_chunks:
        print("ERROR: Act-1 stream has no final Wheel Turn to split clip2 from.",
              file=sys.stderr)
        return 2

    renderer = TerminalRenderer()
    cmd1 = "python cli/mahoraga_cli.py --file examples/demo_vuln.py --file-prompt"
    cmd3 = 'python cli/mahoraga_cli.py "Audit this token check — CLEAN if safe"'

    print("rendering clip1 (wheel scan) ...")
    clip1 = build_clip_frames(
        renderer, command=cmd1, chunks=clip1_chunks,
        typing_frames=36, stream_frames=150, hold_frames=36,
        act_label="ACT 1 — ADAPTATION ON REAL BUGS",
        badge=None)
    print("rendering clip2 (patch lock) ...")
    clip2 = build_clip_frames(
        renderer, command=cmd1, chunks=clip2_chunks,
        typing_frames=0, stream_frames=150, hold_frames=45,
        act_label="ACT 1 — PATCH LOCKED",
        start_buffer=start2,
        badge="✦ PHENOMENON ADAPTED — PATCH LOCKED")
    print("rendering clip3 (zero false positives) ...")
    clip3 = build_clip_frames(
        renderer, command=cmd3, chunks=act2_chunks,
        typing_frames=24, stream_frames=120, hold_frames=30,
        act_label="ACT 2 — ZERO FALSE-POSITIVE FLEX",
        badge="✦ NO VULNERABILITY FOUND — CLEAN", cta=True)

    clips_dir = ROOT / args.clips_dir
    outputs = []
    for name, frames in (("clip1_wheel_scan.mp4", clip1),
                         ("clip2_patch_lock.mp4", clip2),
                         ("clip3_zero_fp.mp4", clip3)):
        path = _save_mp4(frames, clips_dir / name)
        outputs.append(path)
        print(f"  {path.relative_to(ROOT)}  {len(frames)/FPS:.1f}s  "
              f"{path.stat().st_size/1024:.0f} KB")

    gif_path = _save_gif([clip1, clip2, clip3], ROOT / args.gif)
    print(f"  {gif_path.relative_to(ROOT)}  {gif_path.stat().st_size/1024/1024:.2f} MB")
    print(f"done in {time.time()-t0:.0f}s — clips + GIF rendered "
          f"({'mock' if args.mock else 'live'} mode)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
