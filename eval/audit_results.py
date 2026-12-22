#!/usr/bin/env python3
"""Read-only audit of saved eval outputs (eval/results.json), EV-31..EV-40.

Re-scores each saved `base`/`target` output with the current (v1.1) scorer
helpers from run_eval.py and prints a clean table separating:
  a) final_answer (strictly after </think>) from the <think> trace,
  b) empty_final (no extractable post-</think> answer),
  c) verdict: explicit flaw vs clean vs clean+optional hardening vs
     code-only vs mandatory-patch / no-verdict,
  d) unchanged_fix (a proposed code block exactly matching the input
     snippet from test_cases.jsonl),
  e) protection preservation (each protection already present in the
     input snippet, and whether any proposed code block keeps it).

This script only reads files and prints to stdout; it never writes
results, docs, or scores. Saved (v1.0) `false_positive` values are shown
alongside the recomputed v1.1 `final_answer_fp`/`full_text_fp` so the two
can be compared before any published numbers are updated.

Examples:
    python eval/audit_results.py
    python eval/audit_results.py --ids EV-36,EV-38 --max-final-chars 160
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_eval as scorer

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_IDS = [f"EV-{i:02d}" for i in range(31, 41)]


def _yn(value):
    return "Y" if value else "-"


def audit_row(case: dict, output: str, saved_score: dict) -> dict:
    output = output or ""
    _think, final, _has_think = scorer.split_think(output)
    scored = scorer.score_output(output, case)
    proposed_code = "\n".join(scorer.extract_code_blocks(final))
    snippet = scorer.extract_input_snippet(case)
    preservation = scorer.protection_preservation(snippet, proposed_code)
    if not preservation:
        prot_text = "-"
    elif not proposed_code.strip():
        prot_text = ",".join(f"{label}:n/a(no code)" for label in preservation)
    else:
        prot_text = ",".join(
            f"{label}:{'Y' if kept else 'N'}" for label, kept in preservation.items())
    return {
        "final": final,
        "empty_final": scored["empty_final"],
        "verdict": scored["verdict"],
        "flaw": scored["has_flaw_claim"],
        "mandatory": scored["has_mandatory_patch"],
        "optional": scored["optional_hardening"],
        "clean_final": scored["clean_verdict_final"],
        "clean_full": scored["clean_verdict_full"],
        "unchanged_fix": scored["unchanged_fix"],
        "protection_regression": scored["protection_regression"],
        "prot_text": prot_text,
        "saved_fp": (saved_score or {}).get("false_positive"),
        "final_fp": scored["final_answer_fp"],
        "full_fp": scored["full_text_fp"],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--results", default=str(ROOT / "eval" / "results.json"))
    ap.add_argument("--cases", default=str(ROOT / "eval" / "test_cases.jsonl"))
    ap.add_argument("--ids", default=",".join(DEFAULT_IDS),
                    help="comma-separated case ids (default EV-31..EV-40)")
    ap.add_argument("--max-final-chars", type=int, default=240,
                    help="truncate final-answer previews in the notes section")
    args = ap.parse_args()

    results = json.loads(Path(args.results).read_text(encoding="utf-8"))
    cases = {}
    for line in Path(args.cases).read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            cases[row["id"]] = row
    ids = [i.strip() for i in args.ids.split(",") if i.strip()]
    missing = [i for i in ids if i not in cases]
    if missing:
        print(f"ERROR: case ids not found in {args.cases}: {', '.join(missing)}",
              file=sys.stderr)
        return 2

    print("# Saved-output audit (read-only re-score with scorer v1.1)")
    print(f"- Results: `{args.results}` (generated_at={results.get('generated_at')}, "
          f"scorer_version={results.get('scorer_version', '1.0 (saved)')})")
    print(f"- Cases: {', '.join(ids)} from `{args.cases}`")
    print("- `savedFP` = false_positive stored in results.json; "
          "`finalFP`/`fullFP` = recomputed v1.1 verdicts. No files written.")
    print()
    print("| Case | Model | empty | verdict | flaw | mand. | opt. | "
          "clean(F/full) | unchanged | prot. preserved (final code) | savedFP | finalFP | fullFP |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    rows = []
    for cid in ids:
        case = cases[cid]
        for label in ("base", "target"):
            output = (results.get("outputs") or {}).get(label, {}).get(cid, "")
            saved = (results.get("scores") or {}).get(label, {}).get(cid, {})
            row = audit_row(case, output, saved)
            rows.append((cid, label, row))
            saved_fp = "-" if row["saved_fp"] is None else _yn(row["saved_fp"]).replace("Y", "YES").replace("-", "no")
            print(f"| {cid} | {label} | {_yn(row['empty_final'])} | {row['verdict']} "
                  f"| {_yn(row['flaw'])} | {_yn(row['mandatory'])} | {_yn(row['optional'])} "
                  f"| {_yn(row['clean_final'])}/{_yn(row['clean_full'])} "
                  f"| {_yn(row['unchanged_fix'])} | {row['prot_text']} "
                  f"| {saved_fp} | {_yn(row['final_fp'])} | {_yn(row['full_fp'])} |")

    print()
    print("## Summary (recomputed v1.1, audited cases only)")
    print()
    print("| Model | empty_final | finalFP | fullFP | unchanged_fix | protection_regression |")
    print("|---|---|---|---|---|---|")
    for label in ("base", "target"):
        mine = [r for _cid, lab, r in rows if lab == label]
        print(f"| {label} | {sum(r['empty_final'] for r in mine)}/{len(mine)} "
              f"| {sum(1 for r in mine if r['final_fp'])}/{len(mine)} "
              f"| {sum(1 for r in mine if r['full_fp'])}/{len(mine)} "
              f"| {sum(r['unchanged_fix'] for r in mine)} "
              f"| {sum(r['protection_regression'] for r in mine)} |")

    print()
    print("## Final-answer previews (post-</think> text only)")
    for cid, label, row in rows:
        preview = " ".join(row["final"].split())
        if len(preview) > args.max_final_chars:
            preview = preview[: args.max_final_chars] + "..."
        print(f"- {cid} {label} [{row['verdict']}]: {preview if preview else '(empty)'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
