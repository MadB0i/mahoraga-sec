#!/usr/bin/env python3
"""1-command post-training finalizer for Mahoraga-4B.

Run AFTER the Kaggle notebook has pushed the GGUF to Hugging Face:

  1. ollama pull hf.co/MadB0i/Mahoraga-4B-Sec-Distill-GGUF:Q4_K_M
  2. python eval/run_eval.py            (40 cases + False-Positive Rate %)
  3. python scripts/sync_launch_docs.py (real metrics + diff into both docs)
  4. python scripts/auto_record_clips.py (live-mode clips + demo GIF)

Flags:
  --skip-pull   skip step 1 (model already pulled)
  --dry-run     print the plan only; execute nothing

Stops at the first failing step and reports its exit code. Nothing here
fabricates results: docs only change when eval really ran.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable
MODEL_REF = "hf.co/MadB0i/Mahoraga-4B-Sec-Distill-GGUF:Q4_K_M"


def build_steps(args) -> list[tuple[str, list[str]]]:
    steps: list[tuple[str, list[str]]] = []
    if not args.skip_pull:
        steps.append((f"Pull GGUF from the Hub ({MODEL_REF})",
                      ["ollama", "pull", MODEL_REF]))
    steps.append(("Run 40-case eval (Base Qwen3-4B vs Mahoraga-4B)",
                  [PYTHON, "eval/run_eval.py"]))
    steps.append(("Sync real metrics + before/after diff into the docs",
                  [PYTHON, "scripts/sync_launch_docs.py"]))
    steps.append(("Render live clips + demo GIF (headless 1080p)",
                  [PYTHON, "scripts/auto_record_clips.py"]))
    return steps


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--skip-pull", action="store_true",
                    help="skip the ollama pull step (model already present)")
    ap.add_argument("--dry-run", action="store_true",
                    help="print each step's command without executing anything")
    args = ap.parse_args()

    steps = build_steps(args)
    print("=" * 72)
    print("MAHORAGA-4B — POST-TRAINING FINALIZER")
    print(f"steps: {len(steps)}" + ("  (dry-run: nothing will execute)" if args.dry_run else ""))
    print("=" * 72)

    for i, (label, cmd) in enumerate(steps, 1):
        display = " ".join(cmd)
        print(f"\n[{i}/{len(steps)}] {label}")
        print(f"  $ {display}")
        if args.dry_run:
            print("  (dry-run — skipped)")
            continue
        try:
            proc = subprocess.run(cmd, cwd=ROOT)
        except FileNotFoundError as exc:
            print(f"STEP FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
            print("Fix the environment (e.g. install Ollama) and re-run; "
                  "use --skip-pull once the model is present.", file=sys.stderr)
            return 2
        except Exception as exc:
            print(f"STEP FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2
        if proc.returncode != 0:
            print(f"STEP FAILED: exit code {proc.returncode} at step {i}/{len(steps)} "
                  f"({label}). Fix the cause and re-run this finalizer.",
                  file=sys.stderr)
            return proc.returncode
        print(f"  OK — step {i}/{len(steps)} complete")

    print("\n" + "=" * 72)
    if args.dry_run:
        print("DRY-RUN COMPLETE — re-run without --dry-run to execute for real.")
    else:
        print("FINALIZER COMPLETE — eval numbers, docs, clips and demo GIF are live.")
        print("Next: review the synced docs, then commit:")
        print("  git add -A && git commit -m \"launch: real eval numbers + live demo clips\"")
    print("=" * 72)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
