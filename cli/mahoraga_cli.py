#!/usr/bin/env python3
"""Mahoraga-4B terminal client — dark-cyber minimalist, Rich + httpx.

Talks to a local Ollama server (http://localhost:11434) or any
OpenAI-compatible server (llama-server, vLLM, ...). Streams the model's
<Wheel Turn> reasoning live: a golden rotating wheel in the header advances
on each `[Wheel Turn k/N - PHASE]:` marker and a status bar tracks
SCAN -> FINDING -> ADAPTING -> VERIFY -> PATCHED. On completion the
reasoning block collapses (dimmed) and the final report/code is rendered
with syntax highlighting.

Usage:
    python cli/mahoraga_cli.py "Patch this SQL injection ..."
    python cli/mahoraga_cli.py --file vulnerable.py
    cat notes.txt | python cli/mahoraga_cli.py
    python cli/mahoraga_cli.py --repl            # interactive REPL
    python cli/mahoraga_cli.py --raw "..."       # plain streaming, no UI
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

import httpx
from rich.console import Console
from rich.live import Live
from rich.markdown import Markdown
from rich.panel import Panel
from rich.prompt import Prompt
from rich.text import Text

SYSTEM_PROMPT = (
    "You are Mahoraga-4B, a defensive application-security / blue-team assistant. "
    "Reason inside <think>...</think> in 2-5 steps labelled "
    "`[Wheel Turn k/N - PHASE]:` progressing SCAN -> FINDING -> ADAPTING -> VERIFY -> PATCHED, "
    "then give root cause, impact, and the production-ready patch/rule outside </think>. "
    "Strictly defensive: remediation and detection only, no exploit payloads."
)

WHEEL_FRAMES = ["◐", "◓", "◑", "◒", "✺", "✦"]
WHEEL_RE = re.compile(r"\[Wheel Turn (\d+)/(\d+) - ([A-Z]+)\]:")
PHASES = ["SCAN", "FINDING", "ADAPTING", "VERIFY", "PATCHED"]
GOLD = "bold #ffb000"
DIM = "dim #8a8f98"
GREEN = "bold #3ddc84"


def wheel_state(buffer: str):
    """Return (phase, k, n, think_text, final_text, done_thinking)."""
    marks = WHEEL_RE.findall(buffer)
    phase, k, n = "SCAN", 0, 0
    if marks:
        k, n, phase = int(marks[-1][0]), int(marks[-1][1]), marks[-1][2]
    think, final, done = "", buffer, False
    if "<think>" in buffer:
        after = buffer.split("<think>", 1)[1]
        if "</think>" in after:
            parts = after.split("</think>", 1)
            think, final, done = parts[0], parts[1], True
            phase = "PATCHED"
        else:
            think, final = after, ""
    return phase, k, n, think, final, done


def status_bar(phase: str, k: int, n: int) -> Text:
    bar = Text()
    bar.append("  STATUS  ", style=GOLD)
    idx = PHASES.index(phase) if phase in PHASES else 0
    for i, ph in enumerate(PHASES):
        label = f" {ph} " if ph == phase else f"  {ph}  "
        style = "reverse bold #ffb000" if i == idx else (GREEN if i < idx else DIM)
        bar.append(label, style=style)
        if i < len(PHASES) - 1:
            bar.append("→", style=DIM)
    if n:
        bar.append(f"   Turn {k}/{n}", style=GOLD)
    return bar


def render_live(buffer: str, t0: float, model: str, done: bool = False) -> Panel:
    phase, k, n, think, final, _ = wheel_state(buffer)
    frame = WHEEL_FRAMES[int((time.time() - t0) * 6) % len(WHEEL_FRAMES)]
    glyph = "✺" if done else frame
    header = Text()
    header.append(f"{glyph}  MAHORAGA-4B ", style=GOLD)
    header.append(f"· {model} · ", style=DIM)
    header.append("PATCHED" if done else phase, style=GREEN if done else GOLD)
    body = Text()
    if think.strip():
        body.append("‹think› (dimmed — full trace with --show-think)\n", style=DIM)
        body.append("\n".join("  " + ln for ln in think.strip().splitlines()[-6:]), style=DIM)
    if final.strip():
        if think.strip():
            body.append("\n\n")
        body.append(final.strip()[-3000:])
    if not body.plain.strip():
        body.append("awaiting first tokens…", style=DIM)
    content = Text()
    content.append_text(header)
    content.append("\n")
    content.append_text(status_bar(phase, k, n))
    content.append("\n\n")
    content.append_text(body)
    return Panel(content, border_style="#ffb000" if not done else "#3ddc84",
                 title="mahoraga-sec", title_align="left", expand=True)


def stream_ollama(client, host, model, messages):
    url = host.rstrip("/") + "/api/chat"
    payload = {"model": model, "messages": messages, "stream": True,
               "options": {"temperature": 0.4, "top_p": 0.9, "repeat_penalty": 1.05, "num_ctx": 8192}}
    with client.stream("POST", url, json=payload) as resp:
        resp.raise_for_status()
        for line in resp.iter_lines():
            if not line.strip():
                continue
            obj = json.loads(line)
            tok = (obj.get("message") or {}).get("content") or ""
            if tok:
                yield tok


def stream_openai(client, host, model, messages):
    url = host.rstrip("/") + "/v1/chat/completions"
    payload = {"model": model, "messages": messages, "stream": True, "temperature": 0.4}
    with client.stream("POST", url, json=payload) as resp:
        resp.raise_for_status()
        for line in resp.iter_lines():
            line = line.strip()
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if data == "[DONE]":
                break
            try:
                obj = json.loads(data)
                tok = obj["choices"][0]["delta"].get("content") or ""
            except Exception:
                continue
            if tok:
                yield tok


def detect_backend(client, host, requested):
    if requested in ("ollama", "openai"):
        return requested
    try:
        r = client.get(host.rstrip("/") + "/api/tags", timeout=5)
        if r.status_code == 200:
            return "ollama"
    except Exception:
        pass
    try:
        r = client.get(host.rstrip("/") + "/v1/models", timeout=5)
        if r.status_code == 200:
            return "openai"
    except Exception:
        pass
    return "ollama"  # default; connection error surfaces clearly downstream


def run_once(console, args, prompt: str, history: list[dict]) -> int:
    messages = [{"role": "system", "content": SYSTEM_PROMPT}] + history + \
               [{"role": "user", "content": prompt}]
    stream_fn = stream_ollama if args._backend == "ollama" else stream_openai
    buffer = ""
    t0 = time.time()
    try:
        with httpx.Client(timeout=600) as client:
            gen = stream_fn(client, args.host, args.model, messages)
            if args.raw:
                for tok in gen:
                    buffer += tok
                    sys.stdout.write(tok)
                    sys.stdout.flush()
                sys.stdout.write("\n")
            else:
                with Live(render_live(buffer, t0, args.model), console=console,
                          refresh_per_second=12, transient=False) as live:
                    for tok in gen:
                        buffer += tok
                        live.update(render_live(buffer, t0, args.model))
                    live.update(render_live(buffer, t0, args.model, done=True))
    except httpx.ConnectError:
        console.print(Panel(
            f"Cannot reach {args.host}.\nStart Ollama (`ollama serve`) or llama-server, "
            f"or pass --host. Backend guessed: {args._backend}.", style="red"))
        return 2
    except Exception as exc:
        console.print(Panel(f"Request failed: {exc}", style="red"))
        return 2

    if not args.raw:
        _, _, _, think, final, _ = wheel_state(buffer)
        if think.strip():
            label = "reasoning trace" if args.show_think else "reasoning (collapsed — use --show-think)"
            shown = think.strip() if args.show_think else \
                think.strip() + "\n…"
            console.print(Panel(Text(shown, style=DIM), title=label,
                                border_style="#5a4a1f" if not args.show_think else "#ffb000"))
        console.print(Panel(Markdown(final.strip() or buffer.strip()),
                            title="report / patch", border_style="#3ddc84"))
    history.append({"role": "user", "content": prompt})
    history.append({"role": "assistant", "content": buffer})
    return 0


def collect_prompt(args) -> str | None:
    if args.file:
        text = Path(args.file).read_text(encoding="utf-8", errors="replace")
        return (f"Audit the following file for defensive security issues and patch it:\n\n```\n{text}\n```"
                if args.file_prompt else text)
    if args.prompt:
        return " ".join(args.prompt)
    if not sys.stdin.isatty():
        text = sys.stdin.read().strip()
        return text or None
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("prompt", nargs="*", help="one-shot prompt (omit for REPL/stdin)")
    ap.add_argument("--file", help="read the prompt (code to audit) from a file")
    ap.add_argument("--file-prompt", action="store_true", help="wrap --file content as an audit request")
    ap.add_argument("--repl", action="store_true", help="interactive REPL")
    ap.add_argument("--raw", action="store_true", help="plain token streaming, no Rich UI")
    ap.add_argument("--show-think", action="store_true", help="expand the reasoning block at the end")
    ap.add_argument("--model", default="mahoraga-4b")
    ap.add_argument("--host", default="http://localhost:11434")
    ap.add_argument("--backend", choices=["auto", "ollama", "openai"], default="auto")
    args = ap.parse_args()

    console = Console()
    with httpx.Client(timeout=10) as probe:
        args._backend = detect_backend(probe, args.host, args.backend)
    if not args.raw and not args.repl:
        console.print(Panel(
            Text.from_markup(
                f"[bold #ffb000]✺ MAHORAGA-4B[/]  [dim]{args.model} → {args.host} ({args._backend})[/]\n"
                "[dim]defensive AppSec mode · wheel-turn trace · Ctrl-C to stop[/dim]"),
            border_style="#ffb000", title="mahoraga-sec", title_align="left"))

    interactive = args.repl or (not args.prompt and not args.file and sys.stdin.isatty()
                                 and not args.raw)
    # When stdin is piped there is no positional prompt: single-shot below.
    if interactive:
        history: list[dict] = []
        console.print("[dim]REPL — /help, /raw, /think, /clear, /model NAME, /exit[/dim]")
        while True:
            try:
                line = Prompt.ask("[bold #ffb000]▸[/]").strip()
            except (EOFError, KeyboardInterrupt):
                break
            if not line:
                continue
            low = line.lower()
            if low in ("/exit", "/quit"):
                break
            if low == "/help":
                console.print("Commands: /raw toggle plain output · /think toggle trace · "
                              "/clear reset history · /model NAME switch model · /exit quit")
                continue
            if low == "/raw":
                args.raw = not args.raw
                console.print(f"[dim]raw={args.raw}[/dim]")
                continue
            if low == "/think":
                args.show_think = not args.show_think
                console.print(f"[dim]show_think={args.show_think}[/dim]")
                continue
            if low == "/clear":
                history.clear()
                console.print("[dim]history cleared[/dim]")
                continue
            if low.startswith("/model "):
                args.model = line.split(None, 1)[1].strip()
                console.print(f"[dim]model={args.model}[/dim]")
                continue
            run_once(console, args, line, history)
        return 0

    prompt = collect_prompt(args)
    if not prompt:
        ap.print_help()
        return 2
    return run_once(console, args, prompt, [])


if __name__ == "__main__":
    raise SystemExit(main())
