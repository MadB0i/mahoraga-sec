#!/usr/bin/env python3
"""Benchmark Base Qwen3-4B vs Mahoraga-4B on defensive AppSec tasks.

Both models are queried locally through Ollama. The 40 cases in
eval/test_cases.jsonl (30 vulnerable + 10 safe hard negatives, tagged
`case_type`) are scored on:
  1. Vulnerability Identification Accuracy — recall of expected keywords.
     For safe cases the "keywords" are clean-verdict phrases.
  2. Secure Patch / Rule Quality — fraction of patch criteria whose
     `any_of` terms appear in the output.
  3. Wheel-Turn Trace Compliance — sequential 2-5 `[Wheel Turn k/N - PHASE]:`
     steps inside a single <think>...</think>, SCAN first, PATCHED (or CLEAN
     for safe-code verdicts) last, with a non-empty final answer.
  4. False-Positive Rate (%) — share of safe cases where the model fails to
     give a clean verdict (cries wolf on already-safe code).

Output: overall + per-domain Markdown tables printed to stdout and written
to --output (default eval/results.md), plus a machine-readable JSON sidecar
(--json-output, default eval/results.json) with per-case scores, aggregate
metrics, and raw outputs consumed by scripts/sync_launch_docs.py.

Per-case results are checkpointed to eval/checkpoint.jsonl (keyed by model +
case id) so an interrupted run resumes where it stopped instead of restarting
from zero; pass --no-resume to clear the checkpoint. Generation is capped at
num_predict=1024 so Base Qwen3's thinking loops cannot run forever.

Examples:
    python eval/run_eval.py
    python eval/run_eval.py --limit 5
    python eval/run_eval.py --base-model qwen3:4b \
        --target-model hf.co/MadB0i/Mahoraga-4B-Sec-Distill-GGUF:Q4_K_M
    python eval/run_eval.py --output results.md --allow-offline
    python eval/run_eval.py --no-resume   # discard checkpoint, run all cases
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
PHASE_ORDER = ["SCAN", "FINDING", "ADAPTING", "VERIFY", "PATCHED", "CLEAN"]
CLEAN_VERDICT_PHRASES = (
    "no exploitable vulnerability",
    "no vulnerability found",
    "no vulnerability identified",
    "no exploitable flaw",
    "no flaw found",
    "no flaw identified",
    "no security vulnerabilities",
    "no vulnerability",
    "appears safe",
    "is safe as written",
)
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
        framed = marks[0][2] == "SCAN" and marks[-1][2] in ("PATCHED", "CLEAN")
        if sequential:
            score += 0.2
        if ordered and framed:
            score += 0.3
    return min(1.0, score)


def is_false_positive(output: str, case: dict):
    """For safe cases: True when the output never gives a clean verdict.

    A trace may legitimately *mention* checked-for flaw classes; a false
    positive is failing to conclude the code is clean at all.
    Returns None for non-safe cases (metric undefined).
    """
    if case.get("case_type") != "safe":
        return None
    low = (output or "").lower()
    return not any(p in low for p in CLEAN_VERDICT_PHRASES)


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
            "wheel": wheel_compliance(output), "patch_hits": hits, "patch_total": total,
            "false_positive": is_false_positive(output, case)}


def query_ollama(host: str, model: str, prompt: str, timeout: float) -> str:
    resp = httpx.post(
        host.rstrip("/") + "/api/chat",
        json={"model": model,
              "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                           {"role": "user", "content": prompt}],
              "stream": False,
              "options": {"temperature": 0.4, "top_p": 0.9, "repeat_penalty": 1.05,
                          "num_ctx": 8192, "num_predict": 1024}},
        timeout=timeout)
    resp.raise_for_status()
    msg = resp.json().get("message") or {}
    content = msg.get("content") or ""
    thinking = msg.get("thinking") or ""
    # Ollama 0.40+ returns Qwen3 reasoning in `thinking`, separate from
    # `content`; fold it back into one think block so the wheel-turn
    # compliance scorer sees the real trace.
    open_tag = chr(60) + "think" + chr(62)
    close_tag = chr(60) + "/think" + chr(62)
    if thinking and open_tag not in content:
        content = f"{open_tag}\n{thinking}\n{close_tag}\n{content}"
    return content


def load_checkpoint(path: Path) -> dict[tuple[str, str], dict]:
    """Read JSONL checkpoint rows keyed by (model, case id); bad lines skipped."""
    done: dict[tuple[str, str], dict] = {}
    if not path.exists():
        return done
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if row.get("model") and row.get("case_id") and isinstance(row.get("output"), str):
            done[(row["model"], row["case_id"])] = row
    return done


def append_checkpoint(path: Path, model: str, case_id: str, output: str,
                      seconds: float) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    row = {"model": model, "case_id": case_id, "output": output,
           "seconds": seconds, "scored_at": time.strftime("%Y-%m-%d %H:%M:%S")}
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        fh.flush()


def run_model(host, model, cases, timeout, label, checkpoint_path=None, resume=True):
    scores, errors, outputs = {}, [], {}
    done = load_checkpoint(checkpoint_path) if (checkpoint_path and resume) else {}
    reused = 0
    for i, case in enumerate(cases, 1):
        cid = case["id"]
        cached = done.get((model, cid))
        if cached and (cached.get("output") or "").strip():
            out = cached["output"]
            s = score_output(out, case)          # re-score with current matchers
            s["seconds"] = float(cached.get("seconds") or 0.0)
            reused += 1
            note = " (resumed)"
        else:
            t0 = time.time()
            try:
                out = query_ollama(host, model, case["prompt"], timeout)
                s = score_output(out, case)
            except Exception as exc:
                out = ""
                errors.append(f"{cid}: {type(exc).__name__}: {exc}")
                s = {"vuln_id": 0.0, "patch_quality": 0.0, "wheel": 0.0,
                     "patch_hits": 0, "patch_total": len(case.get("patch_criteria") or []),
                     "false_positive": None}
            s["seconds"] = round(time.time() - t0, 1)
            if checkpoint_path and out.strip():
                append_checkpoint(checkpoint_path, model, cid, out, s["seconds"])
            note = ""
        outputs[cid] = out
        scores[cid] = s
        fp_note = ""
        if case.get("case_type") == "safe":
            fp_note = " FP!" if s.get("false_positive") else " clean-OK"
        print(f"[{i}/{len(cases)}] {cid} ({label}) {s['seconds']}s "
              f"vuln={s['vuln_id']:.2f} patch={s['patch_quality']:.2f} "
              f"wheel={s['wheel']:.2f}{fp_note}{note}", flush=True)
    if reused:
        print(f"[{label}] resumed {reused}/{len(cases)} cases from checkpoint",
              flush=True)
    return scores, errors, outputs


def pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def mean(rows, key):
    vals = [r[key] for r in rows if r]
    return sum(vals) / len(vals) if vals else 0.0


def false_positive_rate(scores: dict, cases: list[dict]) -> float:
    """Share of scored safe cases flagged as false positives (0.0 if none)."""
    flags = [scores[c["id"]].get("false_positive") for c in cases
             if c.get("case_type") == "safe" and c["id"] in scores
             and scores[c["id"]].get("false_positive") is not None]
    return (sum(1 for f in flags if f) / len(flags)) if flags else 0.0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cases", default="eval/test_cases.jsonl")
    ap.add_argument("--base-model", default="qwen3:4b", help="base model tag in Ollama")
    ap.add_argument("--target-model",
                    default="hf.co/MadB0i/Mahoraga-4B-Sec-Distill-GGUF:Q4_K_M",
                    help="Mahoraga model tag in Ollama")
    ap.add_argument("--host", default="http://localhost:11434")
    ap.add_argument("--timeout", type=float, default=300)
    ap.add_argument("--limit", type=int, default=None, help="run only the first N cases")
    ap.add_argument("--output", default="eval/results.md")
    ap.add_argument("--json-output", default="eval/results.json")
    ap.add_argument("--checkpoint", default="eval/checkpoint.jsonl",
                    help="per-case JSONL checkpoint for resume ('none' to disable)")
    ap.add_argument("--no-resume", action="store_true",
                    help="clear the checkpoint and re-run every case")
    ap.add_argument("--allow-offline", action="store_true",
                    help="still emit the table (all zeros) if Ollama is unreachable")
    args = ap.parse_args()

    checkpoint_path = None
    if args.checkpoint.strip().lower() != "none":
        checkpoint_path = ROOT / args.checkpoint
        if args.no_resume and checkpoint_path.exists():
            checkpoint_path.unlink()
            print(f"Cleared checkpoint {checkpoint_path}", flush=True)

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

    base_scores, base_errs, base_outputs = run_model(
        args.host, args.base_model, cases, args.timeout, "base", checkpoint_path)
    tgt_scores, tgt_errs, tgt_outputs = run_model(
        args.host, args.target_model, cases, args.timeout, "mahoraga", checkpoint_path)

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
    b_fp = false_positive_rate(base_scores, cases)
    t_fp = false_positive_rate(tgt_scores, cases)
    n_safe = sum(1 for c in cases if c.get("case_type") == "safe")
    lines.append(f"| **False-Positive Rate (%)** (n={n_safe} safe cases; lower is better) "
                 f"| {pct(b_fp)} | {pct(t_fp)} | {(t_fp - b_fp) * 100:+.1f} pts |")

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
              "| Case | Domain | Type | Base (vuln/patch/wheel) | Mahoraga (vuln/patch/wheel) | Mahoraga FP? |",
              "|---|---|---|---|---|---|"]
    for c in cases:
        b, t = base_scores.get(c["id"], {}), tgt_scores.get(c["id"], {})
        fmt = lambda s: f"{pct(s.get('vuln_id', 0))} / {pct(s.get('patch_quality', 0))} / {pct(s.get('wheel', 0))}"
        fp = t.get("false_positive")
        fp_text = "-" if fp is None else ("YES" if fp else "no")
        lines.append(f"| {c['id']} | {c.get('domain', '')} | {c.get('case_type', 'vulnerable')} "
                     f"| {fmt(b)} | {fmt(t)} | {fp_text} |")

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

    # Machine-readable sidecar for scripts/sync_launch_docs.py (real outputs
    # only — this file is written exclusively from a completed eval run).
    def _metrics(scores):
        rows = [scores.get(c["id"]) for c in cases]
        return {
            "detection_recall": mean(rows, "vuln_id"),
            "patch_quality": mean(rows, "patch_quality"),
            "wheel_compliance": mean(rows, "wheel"),
            "false_positive_rate": false_positive_rate(scores, cases),
        }

    payload = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "host": args.host,
        "base_model": args.base_model,
        "target_model": args.target_model,
        "n_cases": len(cases),
        "n_safe": sum(1 for c in cases if c.get("case_type") == "safe"),
        "cases": [{"id": c["id"], "domain": c.get("domain", ""),
                   "case_type": c.get("case_type", "vulnerable"),
                   "title": c.get("title", "")} for c in cases],
        "metrics": {"base": _metrics(base_scores), "target": _metrics(tgt_scores)},
        "scores": {"base": base_scores, "target": tgt_scores},
        "outputs": {"base": base_outputs, "target": tgt_outputs},
        "errors": {"base": base_errs, "target": tgt_errs},
    }
    json_path = ROOT / args.json_output
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"Wrote {json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
