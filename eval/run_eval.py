#!/usr/bin/env python3
"""Benchmark Base Qwen3-4B vs Mahoraga-4B on defensive AppSec tasks.

Both models are queried locally through Ollama. Each of the 30 cases in
eval/test_cases.jsonl is scored on:
  1. Vulnerability Identification Accuracy — recall of expected keywords.
  2. Secure Patch / Rule Quality — fraction of patch criteria whose
     `any_of` terms appear in the output.
  3. Wheel-Turn Trace Compliance — sequential 2-5 `[Wheel Turn k/N - PHASE]:`
     steps inside a single <think>...</think>, SCAN first, PATCHED last,
     with a non-empty final answer.

Output: overall + per-domain Markdown tables printed to stdout and written
to --output (default eval/results.md).

Examples:
    python eval/run_eval.py
    python eval/run_eval.py --base-model qwen3:4b --target-model mahoraga-4b --limit 5
    python eval/run_eval.py --output results.md --allow-offline
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections import defaultdict
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
PHASE_ORDER = ["SCAN", "FINDING", "ADAPTING", "VERIFY", "PATCHED"]
WHEEL_RE = re.compile(r"\[Wheel Turn (\d+)/(\d+) - ([A-Z]+)\]:")
SYSTEM_PROMPT = (
    "You are a defensive application-security assistant. Reason inside "
    "<think>...</think> in 2-5 steps labelled `[Wheel Turn k/N - PHASE]:` "
    "(SCAN -> ... -> PATCHED), then give the patch/rule outside </think>."
)


def wheel_compliance(text: str) -> float:
    """Fractional score in [0,1]: structure (0.5) + sequence/phases (0.5)."""
    if not text or text.count("<think>") != 1 or text.count("</think>") != 1:
        return 0.0
    start = text.index("<think>") + len("<think>")
    end = text.index("</think>")
    if end < start:
        return 0.0
    think, final = text[start:end], text[end + len("</think>"):]
    score = 0.25  # well-formed single think block
    if final.strip():
        score += 0.25
    marks = [(int(k), int(n), ph) for k, n, ph in WHEEL_RE.findall(think)]
    if 2 <= len(marks) <= 5 and marks:
        total = marks[0][1]
        sequential = all(k == i + 1 and n == total for i, (k, n, _) in enumerate(marks))
        idx = [PHASE_ORDER.index(p) for _, _, p in marks if p in PHASE_ORDER]
        ordered = idx == sorted(idx) and len(idx) == len(marks)
        framed = marks[0][2] == "SCAN" and marks[-1][2] == "PATCHED"
        if sequential:
            score += 0.2
        if ordered and framed:
            score += 0.3
    return min(1.0, score)


def score_output(output: str, case: dict) -> dict:
    low = output.lower()
    kws = case.get("expected_keywords") or []
    vuln = (sum(1 for kw in kws if kw.lower() in low) / len(kws)) if kws else 0.0
    criteria = case.get("patch_criteria") or []
    hits, total = 0, 0
    for c in criteria:
        terms = c.get("any_of") or c.get("keywords") or []
        if not terms:
            continue
        total += 1
        if any(str(t).lower() in low for t in terms):
            hits += 1
    patch = (hits / total) if total else 0.0
    return {"vuln_id": vuln, "patch_quality": patch,
            "wheel": wheel_compliance(output), "patch_hits": hits, "patch_total": total}


def query_ollama(host: str, model: str, prompt: str, timeout: float) -> str:
    resp = httpx.post(
        host.rstrip("/") + "/api/chat",
        json={"model": model,
              "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                           {"role": "user", "content": prompt}],
              "stream": False,
              "options": {"temperature": 0.4, "top_p": 0.9, "repeat_penalty": 1.05, "num_ctx": 8192}},
        timeout=timeout)
    resp.raise_for_status()
    return (resp.json().get("message") or {}).get("content") or ""


def run_model(host, model, cases, timeout, label):
    scores, errors = {}, []
    for i, case in enumerate(cases, 1):
        t0 = time.time()
        try:
            out = query_ollama(host, model, case["prompt"], timeout)
            s = score_output(out, case)
        except Exception as exc:
            errors.append(f"{case['id']}: {exc}")
            s = {"vuln_id": 0.0, "patch_quality": 0.0, "wheel": 0.0,
                 "patch_hits": 0, "patch_total": len(case.get("patch_criteria") or [])}
        s["seconds"] = round(time.time() - t0, 1)
        scores[case["id"]] = s
        print(f"[{label} {i}/{len(cases)}] {case['id']} "
              f"vuln={s['vuln_id']:.2f} patch={s['patch_quality']:.2f} wheel={s['wheel']:.2f} ({s['seconds']}s)")
    return scores, errors


def pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def mean(rows, key):
    vals = [r[key] for r in rows if r]
    return sum(vals) / len(vals) if vals else 0.0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cases", default="eval/test_cases.jsonl")
    ap.add_argument("--base-model", default="qwen3:4b", help="base model tag in Ollama")
    ap.add_argument("--target-model", default="mahoraga-4b", help="Mahoraga model tag in Ollama")
    ap.add_argument("--host", default="http://localhost:11434")
    ap.add_argument("--timeout", type=float, default=300)
    ap.add_argument("--limit", type=int, default=None, help="run only the first N cases")
    ap.add_argument("--output", default="eval/results.md")
    ap.add_argument("--allow-offline", action="store_true",
                    help="still emit the table (all zeros) if Ollama is unreachable")
    args = ap.parse_args()

    cases_path = ROOT / args.cases
    cases = [json.loads(l) for l in cases_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    if args.limit:
        cases = cases[: args.limit]
    if not cases:
        print(f"ERROR: no cases in {cases_path}", file=sys.stderr)
        return 2

    # Fast reachability probe.
    try:
        httpx.get(args.host.rstrip("/") + "/api/tags", timeout=10).raise_for_status()
    except Exception as exc:
        print(f"Ollama unreachable at {args.host}: {exc}\n"
              f"Start it with `ollama serve` and pull both models:\n"
              f"  ollama pull {args.base_model}\n  ollama create {args.target_model} -f Modelfile",
              file=sys.stderr)
        if not args.allow_offline:
            return 2
        cases = cases  # emit zeroed table below

    base_scores, base_errs = run_model(args.host, args.base_model, cases, args.timeout, "base")
    tgt_scores, tgt_errs = run_model(args.host, args.target_model, cases, args.timeout, "target")

    base_rows = [base_scores.get(c["id"]) for c in cases]
    tgt_rows = [tgt_scores.get(c["id"]) for c in cases]

    lines = [
        "# Mahoraga-4B vs Base Qwen3-4B — Defensive AppSec Evaluation",
        "",
        f"- Cases: {len(cases)} (`{args.cases}`)",
        f"- Base model: `{args.base_model}` · Mahoraga: `{args.target_model}`",
        f"- Host: `{args.host}` · Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "## Overall (mean score)",
        "",
        "| Metric | Base Qwen3-4B | Mahoraga-4B | Δ (Mahoraga − Base) |",
        "|---|---|---|---|",
    ]
    for label, key in (("Vulnerability Identification Accuracy", "vuln_id"),
                       ("Secure Patch / Rule Quality", "patch_quality"),
                       ("Wheel-Turn Trace Compliance", "wheel")):
        b, t = mean(base_rows, key), mean(tgt_rows, key)
        lines.append(f"| {label} | {pct(b)} | {pct(t)} | {(t - b) * 100:+.1f} pts |")
    b_all = sum(mean(base_rows, k) for k in ("vuln_id", "patch_quality", "wheel")) / 3
    t_all = sum(mean(tgt_rows, k) for k in ("vuln_id", "patch_quality", "wheel")) / 3
    lines.append(f"| **Combined** | **{pct(b_all)}** | **{pct(t_all)}** | **{(t_all - b_all) * 100:+.1f} pts** |")

    lines += ["", "## Per-domain combined score", "",
              "| Domain | n | Base | Mahoraga | Δ |", "|---|---|---|---|---|"]
    by_domain = defaultdict(list)
    for c in cases:
        by_domain[c.get("domain", "unknown")].append(c)
    for domain in sorted(by_domain):
        rows = by_domain[domain]
        def combined(scores):
            vals = []
            for c in rows:
                s = scores.get(c["id"])
                if s:
                    vals.append((s["vuln_id"] + s["patch_quality"] + s["wheel"]) / 3)
            return sum(vals) / len(vals) if vals else 0.0
        b, t = combined(base_scores), combined(tgt_scores)
        lines.append(f"| {domain} | {len(rows)} | {pct(b)} | {pct(t)} | {(t - b) * 100:+.1f} pts |")

    lines += ["", "## Per-case detail", "",
              "| Case | Domain | Base (vuln/patch/wheel) | Mahoraga (vuln/patch/wheel) |",
              "|---|---|---|---|"]
    for c in cases:
        b, t = base_scores.get(c["id"], {}), tgt_scores.get(c["id"], {})
        fmt = lambda s: f"{pct(s.get('vuln_id', 0))} / {pct(s.get('patch_quality', 0))} / {pct(s.get('wheel', 0))}"
        lines.append(f"| {c['id']} | {c.get('domain', '')} | {fmt(b)} | {fmt(t)} |")

    if base_errs or tgt_errs:
        lines += ["", "## Errors", ""]
        lines += [f"- Base: {e}" for e in base_errs] + [f"- Mahoraga: {e}" for e in tgt_errs]

    lines += ["", "_Keyword/criteria recall is a lightweight proxy — confirm borderline cases "
              "with human review before publishing scores._", ""]
    report = "\n".join(lines)
    out_path = ROOT / args.output
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(report, encoding="utf-8")
    print("\n" + report)
    print(f"Wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
