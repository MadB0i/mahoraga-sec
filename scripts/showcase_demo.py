#!/usr/bin/env python3
"""Screen-recording-ready Mahoraga-4B live showcase (OBS / ScreenToGif / VHS).

Two acts against local Ollama:
  Act 1 — adaptation on real bugs: audits examples/demo_vuln.py via
          cli/mahoraga_cli.py (rotating golden wheel, then the locked fix).
  Act 2 — zero false-positive flex: a clean, already-hardened snippet must
          come back SCAN -> VERIFY -> CLEAN with no invented bugs.

Usage:
    python scripts/showcase_demo.py                     # live Ollama, normal pace
    python scripts/showcase_demo.py --mock --pace fast  # offline dry-run
    python scripts/showcase_demo.py --pace slow         # leisurely recording

The terminal is cleared, local paths are hidden, and commands are typed
smoothly. For deterministic rendering without a model, use assets/demo.tape
with Charmbracelet VHS, or --mock here.
"""
from __future__ import annotations

import argparse
import importlib.util
import subprocess
import sys
import time
from pathlib import Path

from rich.console import Console
from rich.live import Live
from rich.text import Text

ROOT = Path(__file__).resolve().parents[1]
GOLD = "bold #ffb000"
DIM = "dim #8a8f98"
GREEN = "bold #34d399"

PACES = {
    "slow":   {"char": 0.045, "token": 0.028, "pause": 2.5},
    "normal": {"char": 0.020, "token": 0.012, "pause": 1.2},
    "fast":   {"char": 0.006, "token": 0.003, "pause": 0.4},
}

SAFE_SNIPPET = (
    "Audit this token check. If no exploitable flaw can be demonstrated, "
    "use 2-3 Wheel Turn steps ending with [Wheel Turn N/N - CLEAN] and say "
    "NO VULNERABILITY FOUND.\n\n"
    "```python\n"
    "import hmac\n"
    "def check_token(provided: str, expected: str) -> bool:\n"
    "    return hmac.compare_digest(provided, expected)\n"
    "```"
)

MOCK_ACT1 = """<think>
[Wheel Turn 1/4 - SCAN]: `search_users` interpolates `name` into `cur.execute(f"...{name}...")`; `thumbnail` runs `subprocess.run(cmd, shell=True)`; `export_report` predicts paths with `tempfile.mktemp`. Three live sinks: SQL text, shell string, shared /tmp.
[Wheel Turn 2/4 - FINDING]: CWE-89 via the f-string (quotes break out of the LIKE literal), CWE-78 via shell parsing of `filename`, and CWE-377 via a guessable temp name in a shared directory.
[Wheel Turn 3/4 - ADAPTING]: Naive escaping fails on stacked queries and Unicode edges. Bind parameters (`?`), pass argv lists with `shell=False`, and use `NamedTemporaryFile` for an unguessable path.
[Wheel Turn 4/4 - PATCHED]: Parameterized LIKE with bound `%{name}%`, list-form subprocess, secure temp file — API shapes unchanged, sinks structurally closed.
</think>

Root cause: untrusted input reaches three interpreters (SQL, shell, filesystem) as text.
Impact: data exfiltration, command execution, temp-file races/symlink attacks.

```python
cur.execute("SELECT id, name, email FROM users WHERE name LIKE ?", (f"%{name}%",))
subprocess.run(["convert", filename, "-resize", "200x200", "thumb.png"], check=False)
with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
    path = fh.name
```
"""

MOCK_ACT2 = """<think>
[Wheel Turn 1/3 - SCAN]: `uid` is digit-validated, then bound via the `?` placeholder into `cur.execute(...)`; no string building touches SQL text.
[Wheel Turn 2/3 - VERIFY]: Checked quotes, UNION tails, type confusion, and empty input — non-digits return 400 before the query; digits are sent as data, never parsed as SQL.
[Wheel Turn 3/3 - CLEAN]: No exploitable vulnerability identified — validation plus bound parameters already enforce the invariant.
</think>

NO VULNERABILITY FOUND — this code is already safe. No patch needed; keep the
validation and regression-test the 400 path.
"""

_cli_spec = importlib.util.spec_from_file_location(
    "mahoraga_cli", ROOT / "cli" / "mahoraga_cli.py")
cli = importlib.util.module_from_spec(_cli_spec)
_cli_spec.loader.exec_module(cli)


def type_command(console: Console, command: str, pace: dict) -> None:
    """Type a shell command character by character (recording-friendly)."""
    line = Text()
    line.append("$ ", style="bold #8a8f98")
    console.print(line, end="")
    buf = Text(style="bold #e8e8e8")
    for ch in command:
        buf.append(ch)
        console.print(buf, end="\r")
        time.sleep(pace["char"])
    console.print(buf)


def stream_mock(console: Console, text: str, pace: dict) -> None:
    """Stream canned output through the real CLI wheel renderer."""
    buffer = ""
    flash = ""
    seen = 0
    t0 = time.time()
    chunks = [text[i:i + 6] for i in range(0, len(text), 6)]
    with Live(cli.render_live(buffer, t0, "mahoraga-4b"), console=console,
              refresh_per_second=12, transient=False) as live:
        for tok in chunks:
            buffer += tok
            marks = cli.WHEEL_RE.findall(buffer)
            if len(marks) > seen:
                seen = len(marks)
                mk, mn, mph = marks[-1]
                flash = f"WHEEL TURN {mk}/{mn} // {mph}"
            live.update(cli.render_live(buffer, t0, "mahoraga-4b", flash=flash))
            time.sleep(pace["token"])
        live.update(cli.render_live(buffer, t0, "mahoraga-4b", done=True))
    time.sleep(pace["pause"] * 0.4)


def run_live_cli(args_list: list[str]) -> int:
    proc = subprocess.run([sys.executable, *args_list], cwd=ROOT)
    return proc.returncode


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mock", action="store_true",
                    help="offline canned stream (no Ollama needed)")
    ap.add_argument("--pace", choices=["slow", "normal", "fast"], default="normal")
    ap.add_argument("--model", default="mahoraga-4b")
    ap.add_argument("--host", default="http://localhost:11434")
    args = ap.parse_args()
    pace = PACES[args.pace]

    console = Console()
    console.clear()
    console.print("MAHORAGA-4B // LOCAL APPSEC ENGINE — 2.5 GB Q4_K_M",
                  style=GOLD, justify="center")
    console.print("defensive code audit · wheel-turn adaptation · zero false positives",
                  style=DIM, justify="center")
    console.print("─" * 72, style="dim #5a4a1f", justify="center")
    console.print()

    # ---------- Act 1 ----------
    console.print("ACT 1 — ADAPTATION ON REAL BUGS", style=GOLD)
    console.print()
    type_command(
        console,
        "python cli/mahoraga_cli.py --file examples/demo_vuln.py --file-prompt",
        pace,
    )
    if args.mock:
        stream_mock(console, MOCK_ACT1, pace)
    else:
        rc = run_live_cli([
            "cli/mahoraga_cli.py", "--file", "examples/demo_vuln.py",
            "--file-prompt", "--model", args.model, "--host", args.host,
        ])
        if rc != 0:
            console.print(f"[red]Act 1 failed (exit {rc}) — is Ollama running? "
                          "Try --mock for an offline dry-run.[/red]")
            return rc
    time.sleep(pace["pause"])
    console.print()

    # ---------- Act 2 ----------
    console.print("ACT 2 — ZERO FALSE-POSITIVE FLEX", style=GOLD)
    console.print()
    type_command(
        console,
        'python cli/mahoraga_cli.py "Audit this already-hardened function…"',
        pace,
    )
    if args.mock:
        stream_mock(console, MOCK_ACT2, pace)
    else:
        rc = run_live_cli([
            "cli/mahoraga_cli.py", SAFE_SNIPPET,
            "--model", args.model, "--host", args.host,
        ])
        if rc != 0:
            console.print(f"[red]Act 2 failed (exit {rc}).[/red]")
            return rc

    console.print()
    console.print("─" * 72, style="dim #5a4a1f", justify="center")
    console.print("SHOWCASE COMPLETE", style=GREEN, justify="center")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
