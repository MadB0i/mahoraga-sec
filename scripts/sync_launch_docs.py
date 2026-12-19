#!/usr/bin/env python3
"""Sync real eval results into HF_MODEL_CARD.md and README.md marked blocks.

Reads the JSON sidecar written by eval/run_eval.py (default
eval/results.json). Until that eval has actually run against the trained
GGUF, the marked blocks keep an explicit `[Pending post-training eval]`
marker — this script never fabricates metrics.

Marked blocks (content between markers is fully regenerated):
    <!-- BENCHMARK_TABLE_START --> ... <!-- BENCHMARK_TABLE_END -->
    <!-- BEFORE_AFTER_START -->    ... <!-- BEFORE_AFTER_END -->

Usage:
    python scripts/sync_launch_docs.py [--eval-json eval/results.json]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS = [ROOT / "HF_MODEL_CARD.md", ROOT / "README.md"]

BENCH_START, BENCH_END = "<!-- BENCHMARK_TABLE_START -->", "<!-- BENCHMARK_TABLE_END -->"
DIFF_START, DIFF_END = "<!-- BEFORE_AFTER_START -->", "<!-- BEFORE_AFTER_END -->"
PENDING = ("[Pending post-training eval — run `python eval/run_eval.py`, "
           "then `python scripts/sync_launch_docs.py`. "
           "No metrics are shown until eval completes on the trained GGUF.]")

METRIC_LABELS = [
    ("detection_recall", "Detection Recall"),
    ("patch_quality", "Patch Quality"),
    ("wheel_compliance", "Wheel-Turn Format Compliance"),
    ("false_positive_rate", "False-Positive Rate (%)"),
]


def _pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def benchmark_table(payload: dict) -> str:
    m = payload["metrics"]
    lines = [
        f"40-case benchmark (30 vulnerable + {payload.get('n_safe', 10)} safe hard negatives) — "
        f"Base `Qwen3-4B` vs Mahoraga-4B, generated {payload.get('generated_at', 'n/a')}.",
        "",
        "| Metric | Base Qwen3-4B | Mahoraga-4B |",
        "|---|---|---|",
    ]
    for key, label in METRIC_LABELS:
        lines.append(f"| {label} | {_pct(m['base'][key])} | {_pct(m['target'][key])} |")
    return "\n".join(lines)


def before_after(payload: dict) -> str:
    outputs = payload.get("outputs", {})
    base_out, tgt_out = outputs.get("base", {}), outputs.get("target", {})
    titles = {c["id"]: c.get("title", "") for c in payload.get("cases", [])}
    case_id = None
    for cand in ("EV-01", *sorted(set(base_out) & set(tgt_out))):
        if base_out.get(cand, "").strip() and tgt_out.get(cand, "").strip():
            case_id = cand
            break
    if case_id is None:
        return PENDING

    def excerpt(text: str, prefix: str, limit: int = 900) -> str:
        body = text.strip()[:limit]
        return "\n".join(f"{prefix} {ln}" for ln in body.splitlines())

    return "\n".join([
        f"**Case {case_id} — {titles.get(case_id, '')}**",
        "",
        "Base Qwen3-4B output (excerpt):",
        "",
        "```text",
        excerpt(base_out[case_id], "-"),
        "```",
        "",
        "Mahoraga-4B output (excerpt):",
        "",
        "```text",
        excerpt(tgt_out[case_id], "+"),
        "```",
    ])


def _replace_block(text: str, start: str, end: str, content: str,
                   heading_hint: str) -> str:
    block = f"{start}\n{content}\n{end}"
    if start in text and end in text:
        pattern = re.compile(re.escape(start) + r".*?" + re.escape(end), re.S)
        return pattern.sub(block, text, count=1)
    # Insert right after the first heading mentioning the hint.
    m = re.search(rf"^#{{1,3}} .*({heading_hint}).*$", text, re.M | re.I)
    if m:
        return text[:m.end()] + "\n\n" + block + "\n" + text[m.end():]
    return text.rstrip() + "\n\n" + block + "\n"


def sync(payload: dict | None) -> list[str]:
    bench = benchmark_table(payload) if payload else PENDING
    diff = before_after(payload) if payload else PENDING
    changed = []
    for path in TARGETS:
        if not path.exists():
            print(f"[warn] {path.name} not found — skipped", file=sys.stderr)
            continue
        text = path.read_text(encoding="utf-8")
        new = _replace_block(text, BENCH_START, BENCH_END, bench, "Benchmark|Evaluation")
        new = _replace_block(new, DIFF_START, DIFF_END, diff, "Benchmark|Evaluation")
        if new != text:
            path.write_text(new, encoding="utf-8")
            changed.append(path.name)
    return changed


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--eval-json", default="eval/results.json")
    args = ap.parse_args()

    json_path = ROOT / args.eval_json
    payload = None
    if json_path.exists():
        try:
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            if "metrics" not in payload or "outputs" not in payload:
                print(f"[warn] {json_path} lacks metrics/outputs — treating as pending",
                      file=sys.stderr)
                payload = None
        except (OSError, json.JSONDecodeError) as exc:
            print(f"[warn] could not read {json_path} ({type(exc).__name__}: {exc}) — pending",
                  file=sys.stderr)
            payload = None
    status = "synced from real eval" if payload else "pending (no fabricated metrics)"
    changed = sync(payload)
    print(f"sync_launch_docs: {status}; updated: {changed or 'none (already current)'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
