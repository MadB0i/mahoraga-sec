#!/usr/bin/env python3
"""Validate data/raw_dataset.jsonl and split into train (95%) / val (5%).

Checks per record:
  * ChatML schema: messages = [system, user, assistant], all non-empty
  * exactly one properly closed <think>...</think> block
  * sequential [Wheel Turn k/N - PHASE]: markers, 2-5 steps, phases in order
    SCAN -> FINDING -> ADAPTING -> VERIFY -> PATCHED, first SCAN, last PATCHED
  * non-empty final output after </think>
  * approximate token-length bounds (chars/4 heuristic)
  * deduplication on normalised user+assistant content

Prints balance statistics (domain, kind, turn-count, phase usage) and writes
data/train.jsonl + data/val.jsonl. Exit code 1 only with --strict on failure.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PHASE_ORDER = ["SCAN", "FINDING", "ADAPTING", "VERIFY", "PATCHED"]
WHEEL_RE = re.compile(r"\[Wheel Turn (\d+)/(\d+) - ([A-Z]+)\]:")

MIN_TOKENS = 120        # approximate, chars/4
MAX_TOKENS = 3072       # training max_seq_length


def approx_tokens(text: str) -> int:
    return max(1, len(text) // 4)


def validate_record(rec: dict) -> list[str]:
    problems: list[str] = []
    msgs = rec.get("messages")
    if not isinstance(msgs, list) or len(msgs) != 3:
        return [f"messages must be a list of 3, got {type(msgs).__name__}/{len(msgs) if isinstance(msgs, list) else '-'}"]
    roles = [m.get("role") for m in msgs]
    if roles != ["system", "user", "assistant"]:
        problems.append(f"roles must be [system,user,assistant], got {roles}")
    contents = [(m.get("content") or "") for m in msgs]
    if any(not c.strip() for c in contents):
        problems.append("system/user/assistant content must be non-empty")
        return problems

    assistant = contents[2]
    if assistant.count("<think>") != 1 or assistant.count("</think>") != 1:
        problems.append("assistant must contain exactly one <think>...</think>")
        return problems
    start = assistant.index("<think>") + len("<think>")
    end = assistant.index("</think>")
    if end < start:
        problems.append("</think> before <think>")
        return problems
    think, final = assistant[start:end], assistant[end + len("</think>"):]
    if not final.strip():
        problems.append("empty final output after </think>")
    if len(final.strip()) < 120:
        problems.append("final output too short (<120 chars)")

    marks = [(int(k), int(n), ph) for k, n, ph in WHEEL_RE.findall(think)]
    if not (2 <= len(marks) <= 5):
        problems.append(f"expected 2-5 Wheel Turn steps, found {len(marks)}")
    else:
        total = marks[0][1]
        if total != len(marks):
            problems.append(f"declared total N={total} != step count {len(marks)}")
        for i, (k, n, phase) in enumerate(marks, start=1):
            if k != i or n != total:
                problems.append(f"non-sequential Wheel Turn markers: {marks}")
                break
            if phase not in PHASE_ORDER:
                problems.append(f"unknown phase {phase!r}")
                break
        idx = [PHASE_ORDER.index(p) for _, _, p in marks if p in PHASE_ORDER]
        if idx != sorted(idx):
            problems.append(f"phases out of order: {[p for _, _, p in marks]}")
        if marks[0][2] != "SCAN" or marks[-1][2] != "PATCHED":
            problems.append("first step must be SCAN, last must be PATCHED")

    total_tokens = approx_tokens("\n".join(contents))
    if total_tokens < MIN_TOKENS:
        problems.append(f"too short (~{total_tokens} tokens < {MIN_TOKENS})")
    if total_tokens > MAX_TOKENS:
        problems.append(f"too long (~{total_tokens} tokens > {MAX_TOKENS})")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", default="data/raw_dataset.jsonl")
    ap.add_argument("--train-out", default="data/train.jsonl")
    ap.add_argument("--val-out", default="data/val.jsonl")
    ap.add_argument("--val-fraction", type=float, default=0.05)
    ap.add_argument("--seed", type=int, default=3407)
    ap.add_argument("--strict", action="store_true", help="exit 1 if any record is rejected")
    ap.add_argument("--no-split", action="store_true", help="validate only, do not write splits")
    args = ap.parse_args()

    in_path = ROOT / args.input
    if not in_path.exists():
        print(f"ERROR: {in_path} not found. Run scripts/generate_dataset.py first.", file=sys.stderr)
        return 2

    valid: list[dict] = []
    seen: set[str] = set()
    rejected: Counter[str] = Counter()
    total = 0
    domains: Counter[str] = Counter()
    kinds: Counter[str] = Counter()
    turns: Counter[int] = Counter()
    phases_used: Counter[str] = Counter()
    token_estimates: list[int] = []

    for lineno, line in enumerate(in_path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        total += 1
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            rejected[f"bad JSON line {lineno}: {exc}"] += 1
            continue
        problems = validate_record(rec)
        if problems:
            for p in problems:
                rejected[p] += 1
            continue
        msgs = rec["messages"]
        key_src = (msgs[1]["content"] + "\n@@@\n" + msgs[2]["content"]).strip().lower()
        key_src = re.sub(r"\s+", " ", key_src)
        digest = hashlib.sha256(key_src.encode()).hexdigest()
        if digest in seen:
            rejected["duplicate (user+assistant)"] += 1
            continue
        seen.add(digest)
        valid.append(rec)
        meta = rec.get("metadata") or {}
        domains[meta.get("domain", "unknown")] += 1
        kinds[meta.get("kind", "unknown")] += 1
        for _, _, phase in WHEEL_RE.findall(msgs[2]["content"]):
            phases_used[phase] += 1
        turns[len(WHEEL_RE.findall(msgs[2]["content"]))] += 1
        token_estimates.append(approx_tokens("\n".join(m.get("content", "") for m in msgs)))

    print(f"total={total} valid={len(valid)} rejected={total - len(valid)}")
    if rejected:
        print("\nRejection reasons:")
        for reason, n in rejected.most_common():
            print(f"  {n:5d}  {reason}")
    print("\nBy domain:")
    for k, v in domains.most_common():
        print(f"  {v:5d}  {k}")
    print("\nBy kind:")
    for k, v in kinds.most_common():
        print(f"  {v:5d}  {k}")
    print("\nWheel-Turn step-count distribution:")
    for k in sorted(turns):
        print(f"  {k} steps: {turns[k]}")
    print("\nPhase usage:")
    for ph in PHASE_ORDER:
        print(f"  {ph}: {phases_used.get(ph, 0)}")
    if token_estimates:
        mean_tok = sum(token_estimates) / len(token_estimates)
        print("\nToken stats (approx. chars/4 over system+user+assistant):")
        print(f"  min={min(token_estimates)}  max={max(token_estimates)}  mean={mean_tok:.0f}  "
              f"(bounds {MIN_TOKENS}-{MAX_TOKENS})")

    if not valid:
        print("\nNo valid records — nothing to split.", file=sys.stderr)
        return 1 if args.strict else 0

    if not args.no_split:
        rng = random.Random(args.seed)
        shuffled = valid[:]
        rng.shuffle(shuffled)
        n_val = max(1, int(round(len(shuffled) * args.val_fraction))) if len(shuffled) >= 20 else 0
        val, train = shuffled[:n_val], shuffled[n_val:]
        for path_str, rows in ((args.train_out, train), (args.val_out, val)):
            path = ROOT / path_str
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("w", encoding="utf-8", newline="\n") as fh:
                for r in rows:
                    fh.write(json.dumps(r, ensure_ascii=False) + "\n")
            print(f"wrote {len(rows):5d} -> {path}")
    return 1 if (args.strict and rejected) else 0


if __name__ == "__main__":
    raise SystemExit(main())
