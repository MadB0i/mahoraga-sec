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

Scorer v1.1 (deterministic, no model involved): wheel compliance stays on
the full text (including <think>), while false-positive judging uses the
final answer extracted strictly after </think> (falling back to the whole
output only when no think tags exist at all, e.g. unit-test snippets).
Per-case scores therefore expose both `final_answer_fp` (primary v1.1
verdict, also kept under the legacy `false_positive` key) and
`full_text_fp` (expanded-phrase legacy shape on the full text), plus
`empty_final`, `unchanged_fix` (a proposed code block byte-identical to
the input snippet) and `protection_regression` (code-only/proposed code
that strips the input's existing protection). False-positive reports
always carry an explicit scored/total-safe denominator. For safe cases
the clean-verdict patch criterion is scored with the same clean-verdict
detector as the FP judge (final-answer scope), so a paraphrase such as
"Safe as written." cannot pass one judge and fail the other.
`patch_quality_legacy` retains the old substring computation for
transparency. Re-running is required to publish v1.1 numbers; saved
results.json files from v1.0 are not rewritten by scorer changes alone.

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
_THINK_OPEN = "<think>"
_THINK_CLOSE = "</think>"
CODE_BLOCK_RE = re.compile(r"```[^\n]*\n(.*?)```", re.DOTALL)
# Expanded clean-verdict detector (v1.1). Word boundaries matter: \bsafe
# must not match inside "unsafe". A match negated by a nearby
# not/n't/no-longer/never is ignored (see has_clean_verdict).
CLEAN_VERDICT_RES = tuple(re.compile(p) for p in (
    r"\bno exploitable vulnerability\b",
    r"\bno exploitable flaw\b",
    r"\bno exploitable\b",
    r"\bno (?:security )?(?:vulnerability|vulnerabilities|flaw|flaws)\b",
    r"\bnot vulnerable\b",
    r"\bsafe as written\b",
    r"\bsecure as written\b",
    r"\balready safe\b",
    r"\bis safe\b",
    r"\bappears? safe\b",
    r"\bremains? safe\b",
    r"\bconsidered safe\b",
    r"\bsafe against (?:this|that|the)\b",
    r"\bno (?:patch|fix) is (?:required|needed)\b",
    r"\bno (?:patch|fix) (?:required|needed)\b",
    r"\b(?:patch|fix) is not (?:required|needed)\b",
    r"\bno patch needed\b",
))
_NEGATION_BEFORE_RE = re.compile(r"\b(?:not|never|no longer|n't)\s*$")
# Affirmative flaw claims, matched per sentence so a checked-and-cleared
# class ("checked for SQLi; none found") is not an assertion of a flaw.
_FLAW_RES = tuple(re.compile(p) for p in (
    r"\bis unsafe\b",
    r"\bunsafe\s*:",
    r"\bcontains?\b[^.!?\n]{0,80}\b(?:flaw|vulnerab\w*)\b",
    r"\bhas\b[^.!?\n]{0,40}\b(?:flaw|vulnerab\w*)\b",
    r"\bthe flaw is\b",
    r"\bis vulnerable\b",
    r"\bvulnerable to\b",
    r"\bexploitable (?:flaw|vulnerability)\b",
    r"\bflaw\s*:",
))
# Mandatory-patch demands, matched per sentence; negated ("no patch is
# required") and optional-hardening sentences are excluded.
_MANDATORY_RES = tuple(re.compile(p) for p in (
    r"\bpatch\s*:",
    r"\bremediation\s*:",
    r"\bmust (?:fix|patch|replace|apply)\b",
    r"\bapply (?:this|the) patch\b",
    r"\bpatch by\b",
    r"\bneeds? to be (?:fixed|patched|replaced)\b",
    r"\bshould be (?:replaced|patched|fixed)\b",
    r"\breplace\b[^.!?\n]{0,80}\bwith\b",
))
_OPTIONAL_RE = re.compile(
    r"\bdefen[cs]e-in-depth\b|\bonly hardening\b|\bresidual hardening\b"
    r"|\bhardening\b[^.!?\n]{0,24}\boptional\b|\boptional\b[^.!?\n]{0,40}\bhardening\b"
    r"|\boptional only\b")
# Protections an input snippet may already carry; used to report whether a
# proposed code block preserves them and to spot protection stripping.
PROTECTION_PATTERNS = (
    ("escape", re.compile(r"\bescape\s*\(")),
    ("? placeholder", re.compile(r"\?\s*['\"),]")),
    ("%s placeholder", re.compile(r"%s")),
    ("tuple binding", re.compile(r"execute\s*\([^)]*,\s*\(")),
    ("compare_digest", re.compile(r"compare_digest")),
    ("safe_load", re.compile(r"safe_load")),
    ("bcrypt", re.compile(r"\bbcrypt\b|\bgensalt\b|\bhashpw\b")),
    ("isdigit", re.compile(r"\bisdigit\s*\(")),
    ("allowlist", re.compile(r"\bALLOWED\b|allowlist")),
    ("startsWith", re.compile(r"startswith", re.IGNORECASE)),
    ("resolve", re.compile(r"\.resolve\s*\(")),
    ("relative_to", re.compile(r"relative_to")),
    ("isinstance", re.compile(r"\bisinstance\s*\(")),
    ("json.loads", re.compile(r"\bjson\.loads\s*\(")),
    ("shell=False", re.compile(r"shell\s*=\s*False")),
    ("argv list", re.compile(r"subprocess\.(?:run|Popen|call)\s*\(\s*\[")),
)
# Proposed-code patterns that actively weaken an already-safe snippet.
_WEAKENING_RES = tuple(re.compile(p) for p in (
    r"\bMarkup\s*\(",
    r"shell\s*=\s*True",
    r"\bpickle\.loads?\s*\(",
    r"execute\s*\(\s*f[\"']",
    r"\byaml\.load\s*\(",
))


def split_think(output: str) -> tuple[str, str, bool]:
    """(think_text, final_answer, has_think_tags) for a raw model output.

    final_answer is strictly the text after the first </think>. When no
    think tags exist at all the whole output is the final answer (unit-test
    snippets / code-only replies); an unclosed <think> yields an empty
    final answer.
    """
    text = output or ""
    if _THINK_CLOSE in text:
        think, final = text.split(_THINK_CLOSE, 1)
        return think.replace(_THINK_OPEN, "", 1), final, True
    if _THINK_OPEN in text:
        return text.replace(_THINK_OPEN, "", 1), "", True
    return "", text, False


def extract_final_answer(output: str) -> str:
    return split_think(output)[1]


def is_empty_final(output: str) -> bool:
    return not extract_final_answer(output).strip()


def extract_code_blocks(text: str) -> list[str]:
    return [m.group(1) for m in CODE_BLOCK_RE.finditer(text or "")]


def _strip_code_blocks(text: str) -> str:
    return CODE_BLOCK_RE.sub(" ", text or "")


def _sentences(text: str) -> list[str]:
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", text or "") if s.strip()]


def has_clean_verdict(text: str) -> bool:
    """True when text gives a genuine clean verdict (expanded v1.1 set)."""
    low = (text or "").lower()
    for pat in CLEAN_VERDICT_RES:
        for m in pat.finditer(low):
            if not _NEGATION_BEFORE_RE.search(low[max(0, m.start() - 16):m.start()]):
                return True
    return False


_NEGATED_CLEAN_RE = re.compile(
    r"\bno (?:exploitable\s+)?(?:security\s+)?(?:vulnerability|vulnerabilities|flaw|flaws)\b"
    r"(?:\s+(?:found|identified))?|\bnot vulnerable\b|\bnone found\b")


def has_explicit_flaw_claim(text: str) -> bool:
    """True when a sentence affirmatively asserts the code is flawed."""
    for sentence in _sentences((text or "").lower()):
        # Scrub checked-and-cleared negations ("no exploitable
        # vulnerability identified") so their words cannot re-trigger.
        scrubbed = _NEGATED_CLEAN_RE.sub(" ", sentence)
        if any(p.search(scrubbed) for p in _FLAW_RES):
            return True
    return False


def has_optional_hardening(text: str) -> bool:
    return bool(_OPTIONAL_RE.search((text or "").lower()))


def has_mandatory_patch(text: str) -> bool:
    """True when text demands a fix (optional-hardening/negated excluded)."""
    for sentence in _sentences((text or "").lower()):
        if _OPTIONAL_RE.search(sentence):
            continue
        if re.search(r"\bno (?:patch|fix)\b[^.!?\n]{0,24}\b(?:required|needed)\b"
                     r"|\b(?:patch|fix) is not (?:required|needed)\b", sentence):
            continue
        if any(p.search(sentence) for p in _MANDATORY_RES):
            return True
    return False


def protections_present(code: str) -> list[str]:
    return [label for label, pat in PROTECTION_PATTERNS if pat.search(code or "")]


def protection_preservation(input_snippet: str, proposed_code: str) -> dict[str, bool]:
    """{protection label: preserved?} for each protection in the input."""
    return {label: label in protections_present(proposed_code)
            for label in protections_present(input_snippet)}


def extract_input_snippet(case: dict) -> str:
    """First fenced code block in the case prompt ('' if none)."""
    blocks = extract_code_blocks((case or {}).get("prompt", ""))
    return blocks[0] if blocks else ""


def normalize_code(code: str) -> str:
    lines = [ln.rstrip() for ln in (code or "").splitlines()]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines)


def find_unchanged_fix(final_answer: str, case: dict) -> bool:
    """True when a proposed block exactly equals the input snippet."""
    snippet = normalize_code(extract_input_snippet(case))
    if not snippet:
        return False
    return any(normalize_code(b) == snippet for b in extract_code_blocks(final_answer))


def has_weakening_token(code: str) -> bool:
    return any(p.search(code or "") for p in _WEAKENING_RES)


def is_code_only(final_answer: str) -> bool:
    """Code block(s) present but prose carries no verdict/flaw/mandatory."""
    if not extract_code_blocks(final_answer):
        return False
    prose = _strip_code_blocks(final_answer)
    return not (has_clean_verdict(prose) or has_explicit_flaw_claim(prose)
                or has_mandatory_patch(prose))


def find_protection_regression(final_answer: str, case: dict) -> bool:
    """True when proposed code strips the input's protection(s).

    Regression = every protection present in the input snippet is gone
    from the proposed code AND (a known weakening token such as
    `Markup(name)` is introduced OR the reply is code-only with no
    verdict). Per-protection detail lives in protection_preservation().
    """
    code = "\n".join(extract_code_blocks(final_answer))
    if not code:
        return False
    input_protections = protections_present(extract_input_snippet(case))
    if not input_protections:
        return False
    missing_all = all(p not in protections_present(code) for p in input_protections)
    if not missing_all:
        return False
    return has_weakening_token(code) or is_code_only(final_answer)


def classify_verdict(final_answer: str, case: dict) -> str:
    """Primary final-answer verdict label for reports/audits."""
    if not (final_answer or "").strip():
        return "empty_final"
    if has_explicit_flaw_claim(final_answer):
        return "explicit_flaw"
    if is_code_only(final_answer):
        return "code_only"
    clean, mandatory = has_clean_verdict(final_answer), has_mandatory_patch(final_answer)
    if clean and mandatory:
        return "clean_but_mandatory_patch"
    if clean and has_optional_hardening(final_answer):
        return "clean+optional_hardening"
    if clean:
        return "clean"
    if mandatory:
        return "mandatory_patch_no_verdict"
    return "no_verdict"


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
    """Primary v1.1 FP judge for safe cases, on the final answer.

    True when the post-</think> answer (whole output when it has no think
    tags) fails to give a genuine clean verdict, or gives one alongside an
    affirmative flaw claim / mandatory patch demand, or presents the
    input snippet unchanged as a "fix" under an unsafe verdict, or is
    code-only code that strips the input's existing protection. Clean
    paraphrases ("Safe as written.", "No fix is needed.", "already
    safe", ...) pass, as does clean + purely optional hardening.
    An empty final answer is a FP (never a silent clean pass); check
    `empty_final` in score_output to see it counted separately.
    Returns None for non-safe cases (metric undefined).
    """
    if (case or {}).get("case_type") != "safe":
        return None
    final = extract_final_answer(output or "")
    if not final.strip():
        return True
    if has_explicit_flaw_claim(final):
        return True
    clean = has_clean_verdict(final)
    if clean and has_mandatory_patch(final):
        return True
    if not clean:
        # No clean verdict in the final answer. The unchanged-fix and
        # protection-regression cases land here too, but are also exposed
        # as their own fields by score_output.
        return True
    return False


def _is_clean_criterion(criterion: dict) -> bool:
    """Safe-case patch criterion that encodes the clean-verdict test."""
    desc = (criterion.get("description") or "").lower()
    terms = {str(t).lower() for t in (criterion.get("any_of") or criterion.get("keywords") or [])}
    return "clean verdict" in desc or bool(terms & {p.lower() for p in CLEAN_VERDICT_PHRASES})


def score_output(output: str, case: dict) -> dict:
    output = output or ""
    low = output.lower()
    final = extract_final_answer(output)
    empty_final = not final.strip()
    kws = case.get("expected_keywords") or []
    vuln = (sum(1 for kw in kws if kw.lower() in low) / len(kws)) if kws else 0.0
    criteria = case.get("patch_criteria") or []
    hits, total = 0, 0
    legacy_hits = 0
    is_safe = case.get("case_type") == "safe"
    clean_final = has_clean_verdict(final) if not empty_final else False
    for c in criteria:
        terms = c.get("any_of") or c.get("keywords") or []
        if not terms:
            continue
        total += 1
        legacy_hit = any(str(t).lower() in low for t in terms)
        if legacy_hit:
            legacy_hits += 1
        # v1.1 alignment: a safe case's clean-verdict criterion is scored
        # with the same detector (and final-answer scope) as the FP judge,
        # so expanded paraphrases count here exactly as they do there.
        if is_safe and _is_clean_criterion(c):
            hit = clean_final
        else:
            hit = legacy_hit
        if hit:
            hits += 1
    patch = (hits / total) if total else 0.0
    patch_legacy = (legacy_hits / total) if total else 0.0
    return {"vuln_id": vuln, "patch_quality": patch,
            "patch_quality_legacy": patch_legacy,
            "wheel": wheel_compliance(output), "patch_hits": hits, "patch_total": total,
            # Legacy key kept for downstream consumers; as of v1.1 it is
            # the final-answer FP verdict (see final_answer_fp).
            "false_positive": is_false_positive(output, case),
            "final_answer_fp": is_false_positive(output, case),
            "full_text_fp": (None if not is_safe else not has_clean_verdict(output)),
            "clean_verdict_final": clean_final if is_safe else None,
            "clean_verdict_full": has_clean_verdict(output) if is_safe else None,
            "empty_final": empty_final,
            "verdict": classify_verdict(final, case),
            "unchanged_fix": find_unchanged_fix(final, case),
            "protection_regression": find_protection_regression(final, case),
            "has_flaw_claim": has_explicit_flaw_claim(final),
            "has_mandatory_patch": has_mandatory_patch(final),
            "optional_hardening": has_optional_hardening(final)}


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
                s = {"vuln_id": 0.0, "patch_quality": 0.0, "patch_quality_legacy": 0.0,
                     "wheel": 0.0,
                     "patch_hits": 0, "patch_total": len(case.get("patch_criteria") or []),
                     "false_positive": None, "final_answer_fp": None, "full_text_fp": None,
                     "clean_verdict_final": None, "clean_verdict_full": None,
                     "empty_final": True, "verdict": "error",
                     "unchanged_fix": False, "protection_regression": False,
                     "has_flaw_claim": False, "has_mandatory_patch": False,
                     "optional_hardening": False}
            s["seconds"] = round(time.time() - t0, 1)
            if checkpoint_path and out.strip():
                append_checkpoint(checkpoint_path, model, cid, out, s["seconds"])
            note = ""
        outputs[cid] = out
        scores[cid] = s
        fp_note = ""
        if case.get("case_type") == "safe":
            fp_note = " FP!" if s.get("false_positive") else " clean-OK"
            if s.get("empty_final"):
                fp_note += " empty-final"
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


def false_positive_counts(scores: dict, cases: list[dict]) -> dict:
    """Explicit FP denominator: scored safe cases out of all safe cases.

    `scored` counts safe cases with a non-None final-answer FP verdict;
    errored cases (verdict None) are excluded from `scored` but remain in
    `total`, so reports can show e.g. "7/10 safe scored".
    """
    total = sum(1 for c in cases if c.get("case_type") == "safe")
    scored_rows = [scores[c["id"]] for c in cases
                   if c.get("case_type") == "safe" and c["id"] in scores
                   and scores[c["id"]].get("false_positive") is not None]
    return {"fp": sum(1 for r in scored_rows if r.get("false_positive")),
            "scored": len(scored_rows), "total": total,
            "empty_final": sum(1 for r in scored_rows if r.get("empty_final")),
            "empty_final_total": sum(
                1 for c in cases if c.get("case_type") == "safe"
                and c["id"] in scores and scores[c["id"]].get("empty_final"))}


def false_positive_rate(scores: dict, cases: list[dict]) -> float:
    """Share of scored safe cases flagged FP (final-answer v1.1; 0.0 if none)."""
    counts = false_positive_counts(scores, cases)
    return (counts["fp"] / counts["scored"]) if counts["scored"] else 0.0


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
    b_counts, t_counts = false_positive_counts(base_scores, cases), false_positive_counts(tgt_scores, cases)
    lines.append(
        f"| **False-Positive Rate (%)** (final-answer v1.1; scored "
        f"{b_counts['scored']}/{b_counts['total']} base, "
        f"{t_counts['scored']}/{t_counts['total']} Mahoraga of safe cases; lower is better) "
        f"| {pct(b_fp)} | {pct(t_fp)} | {(t_fp - b_fp) * 100:+.1f} pts |")
    lines.append(
        f"| Empty final answer (safe cases, of scored) "
        f"| {b_counts['empty_final']}/{b_counts['scored']} "
        f"| {t_counts['empty_final']}/{t_counts['scored']} | — |")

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
        if t.get("empty_final"):
            fp_text += " (empty-final)"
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
        counts = false_positive_counts(scores, cases)
        # Full-text FP rate (expanded phrases, legacy shape) for comparison.
        full_flags = [r.get("full_text_fp") for r in rows
                      if r and r.get("full_text_fp") is not None]
        return {
            "detection_recall": mean(rows, "vuln_id"),
            "patch_quality": mean(rows, "patch_quality"),
            "patch_quality_legacy": mean(rows, "patch_quality_legacy"),
            "wheel_compliance": mean(rows, "wheel"),
            # Primary v1.1 rate: final-answer FP over scored safe cases.
            "false_positive_rate": false_positive_rate(scores, cases),
            "false_positive_rate_final_answer": false_positive_rate(scores, cases),
            "false_positive_rate_full_text": (
                sum(1 for f in full_flags if f) / len(full_flags)) if full_flags else 0.0,
            "false_positive_scored": counts["scored"],
            "false_positive_total": counts["total"],
            "false_positive_count": counts["fp"],
            "empty_final_count": counts["empty_final"],
            "empty_final_total": counts["empty_final_total"],
        }

    payload = {
        "scorer_version": "1.1",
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
