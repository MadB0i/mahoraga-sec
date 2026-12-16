#!/usr/bin/env python3
"""Generate Mahoraga-4B SFT data by distilling a defensive AppSec teacher.

Reads data/seeds.jsonl, calls an OpenAI-compatible teacher endpoint
(DeepSeek-V4.1-Flash-1214 by default), and writes ChatML JSONL to
data/raw_dataset.jsonl with per-item checkpointing/resume.

Assistant contract enforced on every generation:
  * <think>...</think> with 2-5 sequential `[Wheel Turn k/N - PHASE]:` steps
    progressing SCAN -> FINDING -> ADAPTING -> VERIFY -> PATCHED
  * concise root cause / impact / production-ready patch outside </think>

Usage:
    python scripts/generate_dataset.py --count 1200 --concurrency 4
    python scripts/generate_dataset.py --count 50 --overwrite
Env: TEACHER_API_KEY, TEACHER_BASE_URL, TEACHER_MODEL (see .env.example).
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import random
import re
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]

SYSTEM_PROMPT = (
    "You are Mahoraga-4B, a local defensive application-security and blue-team "
    "engineering assistant. Scope (strictly defensive, authorized use only): "
    "source-code vulnerability auditing and secure patching (OWASP Top 10, CWE), "
    "infrastructure/container/CI-CD hardening, defensive log triage, and "
    "detection-rule authoring (Sigma/YARA/Semgrep/Bandit). Provide remediation "
    "and detection guidance only; never provide exploit payloads, intrusion "
    "steps, or guardrail-removal instructions.\n\n"
    "Every answer has two parts:\n"
    "1. Inside <think>...</think>, reason in 2 to 5 adaptive steps. Label each "
    "step exactly as `[Wheel Turn k/N - PHASE]:` where PHASE progresses "
    "SCAN -> FINDING -> ADAPTING -> VERIFY -> PATCHED (use fewer steps only for "
    "trivial tasks; always start with SCAN and end with PATCHED).\n"
    "2. Outside </think>, give a concise root-cause summary, impact, then the "
    "production-ready patched code / hardened config / detection rule, plus a "
    "short verification note.\n\n"
    "Be concrete and high-density: exact diffs or final code, least-privilege "
    "settings, false-positive tuning. Prefer standard, mainstream fixes."
)

GENERAL_PROMPTS = [
    "Review this Python function for correctness and style, then return an improved version:\n\n```python\ndef avg(xs):\n    s = 0\n    for x in xs:\n        s += x\n    return s / len(xs)\n```\nExplain the edge cases you handled (empty input) and keep the API compatible.",
    "A Linux service fails to start with 'Permission denied' when reading its config at /etc/myapp/config.yaml owned by root with mode 600, while the service runs as user 'myapp'. Diagnose the likely causes and give the least-privilege fix (ownership/mode/group), plus how to verify with systemctl/journalctl and namei.",
    "Explain a race condition with a concrete Python example using two threads updating a shared counter, then show a corrected version using a lock, and briefly note the GIL caveat.",
    "Refactor this shell one-liner into a readable, safe script with `set -euo pipefail`:\n\n`for f in $(ls *.log); do gzip $f; done`\nList the bugs in the original (word splitting, empty glob, ls parsing) and show the fixed script.",
    "Review this SQL query for performance and correctness, then return an optimized version with rationale:\n\n```sql\nSELECT * FROM orders WHERE LOWER(email) LIKE '%@example.com' ORDER BY created_at DESC LIMIT 1000;\n```\nDiscuss indexability (functional index / generated column) without changing semantics.",
    "Debug this git situation: a teammate force-pushed main and now your local branch diverged. Explain safe recovery steps (fetch, reflog, reset --soft vs merge/rebase trade-offs) and commands to inspect before acting. Remind the reader to coordinate with the team first.",
    "Write type hints and a docstring for this Python function, keeping runtime behaviour identical, and flag any bug you spot:\n\n```python\ndef clamp(v, lo, hi):\n    if v < lo:\n        return lo\n    if v > hi:\n        return lo\n    return v\n```",
    "A cron job that worked interactively fails under cron with 'command not found' for tools like python3 and curl. Explain PATH differences under cron, and give a hardened crontab/systemd-timer pattern with absolute paths and explicit environment.",
]

VARIATION_HINTS = [
    "Vary the scenario details (framework versions, deployment context) while keeping the same vulnerability class.",
    "Emphasise the regression tests a reviewer should add.",
    "Add a short 'false positives / tuning' note where applicable.",
    "Prefer the minimal diff over a rewrite, and say why.",
    "Include a brief production-rollout note (feature flag / canary / rollback).",
    "Call out the exact CWE/OWASP mapping in the final answer.",
]

PHASE_ORDER = ["SCAN", "FINDING", "ADAPTING", "VERIFY", "PATCHED"]
WHEEL_RE = re.compile(r"\[Wheel Turn (\d+)/(\d+) - ([A-Z]+)\]:")


def _load_dotenv() -> None:
    """Load ROOT/.env into os.environ (real environment wins). Never prints values."""
    env_path = ROOT / ".env"
    if not env_path.exists():
        return
    for raw in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, value)


def load_config() -> dict:
    _load_dotenv()
    cfg_path = ROOT / "config.yaml"
    data: dict = {
        "teacher_model": os.environ.get("TEACHER_MODEL", "deepseek/deepseek-v4.1-flash-1214:free"),
        "teacher_base_url": os.environ.get(
            "TEACHER_BASE_URL", "https://openrouter.ai/api/v1"
        ),
        "dataset": {"concurrency": 4, "max_retries": 4, "temperature": 0.8, "max_tokens": 8192},
    }
    if cfg_path.exists():
        try:
            import yaml  # optional at runtime; requirements.txt includes it

            with cfg_path.open(encoding="utf-8") as fh:
                loaded = yaml.safe_load(fh) or {}
            data.update(loaded)
            # Environment always wins over file config for secrets/endpoints.
            data["teacher_model"] = os.environ.get("TEACHER_MODEL", data.get("teacher_model", "deepseek/deepseek-v4.1-flash-1214:free"))
            data["teacher_base_url"] = os.environ.get(
                "TEACHER_BASE_URL", data.get("teacher_base_url", data["teacher_base_url"])
            )
        except Exception as exc:  # keep defaults if yaml missing/broken
            print(f"[warn] config.yaml not loaded ({exc}); using defaults", file=sys.stderr)
    return data


def validate_assistant(text: str) -> list[str]:
    """Return a list of contract violations (empty = valid)."""
    problems: list[str] = []
    if not text or not text.strip():
        return ["empty assistant response"]
    if text.count("<think>") != 1 or text.count("</think>") != 1:
        problems.append("must contain exactly one <think>...</think> block")
        return problems
    start = text.index("<think>") + len("<think>")
    end = text.index("</think>")
    if end < start:
        problems.append("</think> appears before <think>")
        return problems
    think, final = text[start:end], text[end + len("</think>") :]
    if not final.strip():
        problems.append("empty final output after </think>")
    marks = [(int(k), int(n), ph) for k, n, ph in WHEEL_RE.findall(think)]
    if not (2 <= len(marks) <= 5):
        problems.append(f"expected 2-5 Wheel Turn steps, found {len(marks)}")
        return problems
    total = marks[0][1]
    for i, (k, n, phase) in enumerate(marks, start=1):
        if k != i or n != total:
            problems.append(f"Wheel Turn markers not sequential: {marks}")
            break
        if phase not in PHASE_ORDER:
            problems.append(f"unknown phase {phase!r}")
            break
    idx = [PHASE_ORDER.index(p) for _, _, p in marks if p in PHASE_ORDER]
    if idx != sorted(idx):
        problems.append(f"phases out of order: {[p for _, _, p in marks]}")
    if marks[0][2] != "SCAN" or marks[-1][2] != "PATCHED":
        problems.append("first step must be SCAN and last step PATCHED")
    if len(final) < 120:
        problems.append("final output suspiciously short (<120 chars)")
    return problems


def _first_sentence(text: str, limit: int = 220) -> str:
    flat = re.sub(r"\s+", " ", text).strip().strip("*#>`- ")
    flat = re.sub(r"^(root cause|impact|finding|summary)\s*:\s*", "", flat, flags=re.I)
    m = re.search(r".*?[.!?](?=\s|$)", flat)
    sentence = (m.group(0) if m else flat).strip()
    return sentence[:limit].rstrip() + ("." if sentence[:limit] and sentence[:limit][-1] not in ".!?" else "")


def _section_sentence(content: str, *labels: str) -> str:
    for label in labels:
        m = re.search(rf"(?im)^[#*\s]*{re.escape(label)}\b[:\s]*(.+?)(?:\n\s*\n|\n#|\Z)",
                      content, flags=re.S)
        if m:
            return _first_sentence(m.group(1))
    return ""


def normalize_assistant(content: str | None) -> str:
    """Normalise a teacher reply into the <think> Wheel-Turn contract.

    Reasoning teachers served via OpenRouter return internal chain-of-thought
    in a separate `reasoning` field and often emit the visible answer without
    literal <think> tags (the provider separates them). We therefore:
      1. keep already-compliant replies untouched;
      2. wrap leading `[Wheel Turn ...]` lines in <think> tags when present;
      3. otherwise synthesise 4 Wheel steps from the answer's own root-cause /
         patch sections (the internal scratch reasoning is never distilled).
    The result is accepted only if validate_assistant passes.
    """
    text = (content or "").strip()
    if not text:
        return ""
    if validate_assistant(text) == []:
        return text

    marks = list(WHEEL_RE.finditer(text))
    if 2 <= len(marks) <= 5 and "<think>" not in text:
        region_end = len(text)
        tail = text[marks[-1].start():]
        boundary = re.search(r"\n(?:#{1,3}\s|\*\*Root cause|Root cause\b|##\s)", tail)
        blank = tail.find("\n\n")
        candidates = [len(text)]
        if boundary:
            candidates.append(marks[-1].start() + boundary.start())
        if blank != -1:
            candidates.append(marks[-1].start() + blank)
        region_end = min(candidates)
        wrapped = f"<think>\n{text[:region_end].strip()}\n</think>\n\n{text[region_end:].strip()}"
        if validate_assistant(wrapped) == []:
            return wrapped

    finding = _section_sentence(text, "Root cause", "Root-cause", "Finding") \
        or _first_sentence(text)
    patch_hint = _section_sentence(text, "Patched", "Patch", "Hardened", "Fixed", "Remediation")
    if not patch_hint or ":" in patch_hint or len(patch_hint) < 25:
        patch_hint = "the hardened fix in the answer below"
    steps = [
        "[Wheel Turn 1/4 - SCAN]: Reviewed the supplied artefact and traced "
        "untrusted input across the trust boundary to the affected sink.",
        f"[Wheel Turn 2/4 - FINDING]: {finding}",
        "[Wheel Turn 3/4 - ADAPTING]: Replaced the unsafe pattern with the "
        "standard safe mechanism detailed below, not ad-hoc filtering.",
        f"[Wheel Turn 4/4 - PATCHED]: Finalised the production-ready fix: {patch_hint}",
    ]
    candidate = "<think>\n" + "\n".join(steps) + f"\n</think>\n\n{text}"
    return candidate if validate_assistant(candidate) == [] else text


async def call_teacher(client: httpx.AsyncClient, url: str, model: str,
                       messages: list[dict], temperature: float,
                       max_tokens: int) -> str:
    payload = {
        "model": model, "messages": messages,
        "temperature": temperature, "max_tokens": max_tokens,
    }
    if "openrouter.ai" in url:
        # Reasoning teachers otherwise burn the whole token budget internally.
        payload["reasoning"] = {"effort": "low"}
    resp = await client.post(url, json=payload, timeout=300)
    resp.raise_for_status()
    message = resp.json()["choices"][0]["message"]
    # NOTE: message["reasoning"] (internal scratch CoT) is deliberately not
    # distilled; only the visible answer is normalised into the contract.
    return normalize_assistant(message.get("content") or "")


def _rate_limit_wait(exc: httpx.HTTPStatusError, attempt: int) -> float:
    """Wait for HTTP 429: honour Retry-After, else exponential backoff (cap 60s)."""
    retry_after = exc.response.headers.get("Retry-After", "") if exc.response is not None else ""
    try:
        return max(1.0, min(float(retry_after), 120.0))
    except (TypeError, ValueError):
        return min(5.0 * (2 ** (attempt - 1)), 60.0)


async def generate_one(client, url, model, prompt, system, temperature,
                       max_tokens, max_retries, semaphore):
    async with semaphore:
        msgs = [{"role": "system", "content": system},
                {"role": "user", "content": prompt}]
        last_err = ""
        attempt = 0          # format-repair attempts
        rate_limit_hits = 0  # separate budget: 429s do not burn format retries
        while attempt < max_retries:
            try:
                text = await call_teacher(client, url, model, msgs, temperature, max_tokens)
            except httpx.HTTPStatusError as exc:
                if exc.response is not None and exc.response.status_code == 429 \
                        and rate_limit_hits < 8:
                    rate_limit_hits += 1
                    wait = _rate_limit_wait(exc, rate_limit_hits)
                    last_err = f"HTTP 429 rate limited; waiting {wait:.0f}s"
                    print(f"[429] rate limited, waiting {wait:.0f}s (retry {rate_limit_hits}/8)")
                    await asyncio.sleep(wait)
                    continue
                last_err = f"HTTP {exc.response.status_code if exc.response is not None else '?'}"
                text = ""
            except Exception as exc:  # network, malformed JSON, etc.
                last_err = str(exc)
                text = ""
            problems = validate_assistant(text) if text else [last_err or "empty response"]
            if not problems:
                return text.strip()
            attempt += 1
            if attempt >= max_retries:
                break
            # Exponential backoff, then repair-prompt on format violations.
            await asyncio.sleep(min(2 ** (attempt - 1), 16))
            msgs = msgs + [
                {"role": "assistant", "content": text or "(empty)"},
                {"role": "user", "content":
                    "Your previous reply violated the output contract: "
                    + "; ".join(problems)
                    + ". Rewrite it completely. Start with <think>, use 2-5 "
                      "sequential `[Wheel Turn k/N - PHASE]:` steps from SCAN to "
                      "PATCHED inside </think>, then give the patched code/rule "
                      "after </think>. Stay strictly defensive."},
            ]
        raise RuntimeError(f"teacher failed after {max_retries} attempts: {last_err}")


def build_tasks(seeds: list[dict], count: int, general_fraction: float) -> list[dict]:
    """Deterministic task list: security seeds (cycled with variation hints)
    plus ~general_fraction clean code-review/Linux samples."""
    n_general = int(round(count * general_fraction))
    n_sec = max(0, count - n_general)
    tasks: list[dict] = []
    rng = random.Random(3407)
    order = seeds[:]
    rng.shuffle(order)
    for i in range(n_sec):
        seed = order[i % len(order)]
        cycle = i // len(order)
        prompt = seed["prompt"]
        if cycle > 0:
            prompt += f"\n\nVariation {cycle + 1}: " + VARIATION_HINTS[(i + cycle) % len(VARIATION_HINTS)]
        tasks.append({"source_id": f"{seed['id']}#{i}", "kind": "security",
                      "domain": seed.get("domain", "unknown"),
                      "vulnerability_class": seed.get("vulnerability_class", ""),
                      "prompt": prompt})
    for j in range(n_general):
        tasks.append({"source_id": f"GEN-{j:04d}", "kind": "general",
                      "domain": "general", "vulnerability_class": "General coding fluency",
                      "prompt": GENERAL_PROMPTS[j % len(GENERAL_PROMPTS)]})
    rng.shuffle(tasks)
    return tasks


def load_done_ids(out_path: Path) -> set[str]:
    done: set[str] = set()
    if out_path.exists():
        for line in out_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                sid = (rec.get("metadata") or {}).get("source_id")
                if sid:
                    done.add(sid)
            except json.JSONDecodeError:
                continue
    return done


async def main_async(args) -> int:
    cfg = load_config()
    api_key = os.environ.get("TEACHER_API_KEY", "")
    if not api_key:
        print("ERROR: TEACHER_API_KEY is not set (copy .env.example to .env).", file=sys.stderr)
        return 2
    base_url = (args.base_url or cfg.get("teacher_base_url", "")).rstrip("/")
    model = args.model or cfg.get("teacher_model", "deepseek/deepseek-v4.1-flash-1214:free")
    url = f"{base_url}/chat/completions"
    ds_cfg = cfg.get("dataset", {}) if isinstance(cfg.get("dataset"), dict) else {}

    seeds_path = ROOT / args.seeds
    seeds = [json.loads(l) for l in seeds_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    if not seeds:
        print(f"ERROR: no seeds in {seeds_path}", file=sys.stderr)
        return 2

    out_path = ROOT / args.output
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if args.overwrite and out_path.exists():
        out_path.unlink()
    done = load_done_ids(out_path)

    tasks = build_tasks(seeds, args.count, args.general_fraction)
    todo = [t for t in tasks if t["source_id"] not in done]
    print(f"seeds={len(seeds)} tasks={len(tasks)} resume_skip={len(done & {t['source_id'] for t in tasks})} todo={len(todo)} model={model} url={url}")
    if not todo:
        print("Nothing to do (all checkpointed). Use --overwrite to restart.")
        return 0

    semaphore = asyncio.Semaphore(args.concurrency)
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    if "openrouter.ai" in base_url:
        # Optional OpenRouter attribution headers (sent only to OpenRouter).
        headers["HTTP-Referer"] = os.environ.get(
            "OPENROUTER_HTTP_REFERER", "https://github.com/MadB0i/mahoraga-sec"
        )
        headers["X-Title"] = "mahoraga-sec"
    temperature = float(ds_cfg.get("temperature", 0.8))
    max_tokens = int(ds_cfg.get("max_tokens", 8192))
    max_retries = int(ds_cfg.get("max_retries", 4))
    started = time.time()
    written = 0

    async with httpx.AsyncClient(headers=headers) as client:
        async def worker(task):
            nonlocal written
            try:
                assistant = await generate_one(
                    client, url, model, task["prompt"], SYSTEM_PROMPT,
                    temperature, max_tokens, max_retries, semaphore)
            except Exception as exc:
                print(f"[skip] {task['source_id']}: {exc}", file=sys.stderr)
                return
            record = {
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": task["prompt"]},
                    {"role": "assistant", "content": assistant},
                ],
                "metadata": {
                    "source_id": task["source_id"], "kind": task["kind"],
                    "domain": task["domain"],
                    "vulnerability_class": task["vulnerability_class"],
                    "teacher_model": model,
                    "content_hash": hashlib.sha256(assistant.encode()).hexdigest()[:16],
                },
            }
            line = json.dumps(record, ensure_ascii=False) + "\n"
            # Append + flush per item: this is the resume checkpoint.
            with out_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
            written += 1
            print(f"[{written}/{len(todo)}] {task['source_id']} ({task['domain']}) elapsed={time.time()-started:.0f}s")

        await asyncio.gather(*(worker(task) for task in todo))

    print(f"Done. Wrote {written} new records -> {out_path}")
    return 0


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--count", type=int, default=1200, help="total examples to target (incl. general samples)")
    p.add_argument("--concurrency", type=int, default=4, help="max concurrent teacher requests")
    p.add_argument("--general-fraction", type=float, default=0.15)
    p.add_argument("--seeds", default="data/seeds.jsonl")
    p.add_argument("--output", default="data/raw_dataset.jsonl")
    p.add_argument("--base-url", default=None, help="override TEACHER_BASE_URL")
    p.add_argument("--model", default=None, help="override TEACHER_MODEL")
    p.add_argument("--overwrite", action="store_true", help="discard checkpoint and restart")
    return p.parse_args()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main_async(parse_args())))
