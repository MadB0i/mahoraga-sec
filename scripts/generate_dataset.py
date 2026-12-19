#!/usr/bin/env python3
"""Generate Mahoraga-4B SFT data by distilling a defensive AppSec teacher.

Reads data/seeds.jsonl, calls an OpenAI-compatible teacher endpoint
(NVIDIA Nemotron-3.5-Lightning-30B-A3B via NVIDIA NIM by default;
OpenRouter still supported), and writes ChatML JSONL to
data/raw_dataset.jsonl with per-item checkpointing/resume.

Assistant contract enforced on every generation:
  * <think>...</think> with 2-5 sequential `[Wheel Turn k/N - PHASE]:` steps
    progressing SCAN -> FINDING -> ADAPTING -> VERIFY -> PATCHED. The teacher
    emits genuine steps inside <wheel_trace> (providers strip <think>); tags
    are renamed deterministically — step text is never synthesized, and
    generic/placeholder/non-specific traces are rejected for regeneration.
  * concise root cause / impact / production-ready patch outside </think>

Usage:
    python scripts/generate_dataset.py --count 1200 --concurrency 4
    python scripts/generate_dataset.py --count 50 --overwrite
Env: TEACHER_API_KEY, TEACHER_BASE_URL, TEACHER_MODEL (see .env.example).
NVIDIA NIM only: TEACHER_ENABLE_THINKING (default false),
TEACHER_REASONING_BUDGET (default 1024, used only when thinking is enabled).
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
    "trivial tasks; always start with SCAN and end with PATCHED). Every step "
    "must cite concrete details from THIS input: exact function/variable/config "
    "names, the specific sink or bypass edge case, why a naive fix fails, and "
    "the exact mechanism that resolves it. Keep all steps together to roughly "
    "120-300 tokens; no generic or placeholder wording.\n"
    "2. Outside </think>, give a concise root-cause summary, impact, then the "
    "production-ready patched code / hardened config / detection rule, plus a "
    "short verification note.\n\n"
    "Be concrete and high-density: exact diffs or final code, least-privilege "
    "settings, false-positive tuning. Prefer standard, mainstream fixes."
)

# Teacher-facing variant: reasoning providers reserve/strip literal <think> tags,
# so the teacher emits genuine steps inside <wheel_trace> at the top of its
# visible reply; call_teacher deterministically renames the tags to <think>
# (never synthesizing step text). SYSTEM_PROMPT above remains the prompt stored
# in the training records.
TEACHER_SYSTEM_PROMPT = SYSTEM_PROMPT.replace(
    "Inside <think>...</think>", "Inside <wheel_trace>...</wheel_trace>"
).replace(
    "Outside </think>,", "Outside </wheel_trace>,"
) + (
    "\n\nDISTILLATION CHANNEL: emit your Wheel Turn trace inside "
    "<wheel_trace>...</wheel_trace> at the very top of your visible reply "
    "(not literal <think> tags), followed immediately by the clean final "
    "report and patched code/rules. Each step must name exact "
    "identifiers/sinks from this input and the precise resolving mechanism; "
    "generic, templated, or placeholder steps will be rejected and regenerated. "
    "Keep the whole trace compact: prefer 3 steps (SCAN -> FINDING -> "
    "PATCHED), each 1-2 short sentences (~40-60 tokens), roughly 120-250 "
    "tokens in total. Do not write "
    "angle-bracket placeholder tokens (e.g. <value>) inside trace steps; "
    "name the concrete identifier from this input instead."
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
        "teacher_model": os.environ.get("TEACHER_MODEL", "nvidia/nemotron-3.5-lightning-30b-a3b"),
        "teacher_base_url": os.environ.get(
            "TEACHER_BASE_URL", "https://integrate.api.nvidia.com/v1"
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
            data["teacher_model"] = os.environ.get("TEACHER_MODEL", data.get("teacher_model", "nvidia/nemotron-3.5-lightning-30b-a3b"))
            data["teacher_base_url"] = os.environ.get(
                "TEACHER_BASE_URL", data.get("teacher_base_url", data["teacher_base_url"])
            )
        except Exception as exc:  # keep defaults if yaml missing/broken
            print(f"[warn] config.yaml not loaded ({type(exc).__name__}: {exc}); using defaults", file=sys.stderr)
    return data


# Boilerplate/placeholder trace detection. Keep in sync with validate_dataset.py.
GENERIC_TRACE_PHRASES = [
    "reviewed the supplied artefact",
    "reviewed the supplied artifact",
    "traced untrusted input across the trust boundary to the affected sink",
    "replaced the unsafe pattern with the standard safe mechanism",
    "standard safe mechanism detailed below",
    "detailed below, not ad-hoc filtering",
    "finalised the production-ready fix: the hardened fix in the answer below",
    "finalized the production-ready fix: the hardened fix",
    "the hardened fix in the answer below",
]
PLACEHOLDER_TRACE_RE = re.compile(
    r"<[a-z_][a-z0-9_]*\s*[>/]|\bTODO\b|\bTBD\b|\blorem\b", re.I
)
_TRACE_STOPWORDS = {
    "the", "and", "with", "from", "this", "that", "into", "over", "under", "such",
    "than", "then", "when", "which", "while", "these", "those", "there", "their",
    "have", "has", "are", "was", "were", "will", "would", "should", "could",
    "about", "between", "through", "against", "without", "within",
    "reviewed", "supplied", "artefact", "artifact", "traced", "boundary",
    "affected", "pattern", "standard", "mechanism", "detailed", "below",
    "replaced", "finalised", "finalized", "production", "answer",
}


def _concrete_token_sets(*texts: str):
    """Strong = identifier-like tokens; weak = long technical words (lowercased)."""
    strong: set[str] = set()
    weak: set[str] = set()
    for text in texts:
        if not text:
            continue
        for span in re.findall(r"`([^`]{1,60})`", text):
            for tok in re.findall(r"[A-Za-z0-9_.\-/]{2,}", span):
                if len(tok) >= 4:
                    strong.add(tok.lower())
        for tok in re.findall(r"[A-Za-z][A-Za-z0-9_.\-/]*", text):
            low = tok.lower()
            identifier_like = (
                "_" in tok or "." in tok or "/" in tok or "-" in tok
                or any(c.isdigit() for c in tok)
                or (any(c.isupper() for c in tok[1:]) and any(c.islower() for c in tok))
            )
            if identifier_like and len(low) >= 3:
                strong.add(low)
            if len(low) >= 7 and low not in _TRACE_STOPWORDS:
                weak.add(low)
    return strong - _TRACE_STOPWORDS, weak - _TRACE_STOPWORDS


def _trace_step_problems(think: str, source_texts: tuple[str, ...]) -> list[str]:
    """Reject templated/placeholder/non-specific Wheel steps (never fabricate)."""
    problems: list[str] = []
    matches = list(WHEEL_RE.finditer(think))
    strong, weak = _concrete_token_sets(*source_texts)
    for i, m in enumerate(matches):
        seg_end = matches[i + 1].start() if i + 1 < len(matches) else len(think)
        step = think[m.end():seg_end].strip()
        phase = m.group(3)
        label = f"Wheel Turn {i + 1} ({phase})"
        if len(step) < 35:
            problems.append(f"{label} too thin (<35 chars)")
        flat = re.sub(r"\s+", " ", step.lower())
        for phrase in GENERIC_TRACE_PHRASES:
            if phrase in flat:
                problems.append(f"{label} boilerplate wording: {phrase!r}")
                break
        if PLACEHOLDER_TRACE_RE.search(step):
            problems.append(f"{label} placeholder wording")
        if source_texts and any(source_texts):
            words = set(re.findall(r"[a-z0-9_.\-/]{3,}", step.lower()))
            strong_hits = words & strong
            weak_hits = words & weak
            if phase in ("FINDING", "PATCHED"):
                if not strong_hits:
                    problems.append(f"{label} cites no concrete identifier from prompt/answer")
            elif not strong_hits and len(weak_hits) < 2:
                problems.append(f"{label} cites no concrete identifier from prompt/answer")
    return problems


def validate_assistant(text: str, user_prompt: str = "") -> list[str]:
    """Return contract violations (empty = valid).

    Besides structure, this enforces genuine traces: no boilerplate/placeholder
    steps, every step must cite concrete prompt/answer identifiers (when
    `user_prompt` is supplied), trace ~120-300 tokens, whole reply < ~2600 tokens.
    """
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
    think_tokens = len(think) // 4
    if think_tokens < 60:
        problems.append(f"trace too thin (~{think_tokens} tokens; target ~120-300)")
    if think_tokens > 450:
        problems.append(f"trace too long (~{think_tokens} tokens; target ~120-300)")
    if len(text) // 4 > 2600:
        problems.append(f"assistant too long (~{len(text) // 4} tokens > 2600)")
    problems.extend(_trace_step_problems(think, (user_prompt, final)))
    return problems


def normalize_assistant(content: str | None) -> str:
    """Convert a teacher reply to the <think> contract by tag rename ONLY.

    Deterministic conversion, never fabricated step text:
      1. already-compliant <think> replies are kept untouched;
      2. a single <wheel_trace>...</wheel_trace> block is renamed to
         <think>...</think> (the channel used because reasoning providers
         strip/reserve literal <think> tags);
      3. bare leading `[Wheel Turn ...]` lines emitted without any wrapper
         tags are wrapped in <think> tags.
    Anything else is returned unchanged so the format-repair/reject path in
    generate_one handles it — step text is never synthesized here.
    """
    text = (content or "").strip()
    if not text:
        return ""
    if validate_assistant(text) == []:
        return text

    if text.count("<wheel_trace>") == 1 and text.count("</wheel_trace>") == 1 \
            and "<think>" not in text and "</think>" not in text:
        return text.replace("<wheel_trace>", "<think>", 1) \
                   .replace("</wheel_trace>", "</think>", 1)

    marks = list(WHEEL_RE.finditer(text))
    if 2 <= len(marks) <= 5 and "<think>" not in text and "<wheel_trace>" not in text:
        tail = text[marks[-1].start():]
        boundary = re.search(r"\n(?:#{1,3}\s|\*\*Root cause|Root cause\b|##\s)", tail)
        blank = tail.find("\n\n")
        candidates = [len(text)]
        if boundary:
            candidates.append(marks[-1].start() + boundary.start())
        if blank != -1:
            candidates.append(marks[-1].start() + blank)
        region_end = min(candidates)
        return f"<think>\n{text[:region_end].strip()}\n</think>\n\n{text[region_end:].strip()}"

    return text


def _is_nvidia_nim(url: str) -> bool:
    return "nvidia.com" in url


def _thinking_enabled() -> bool:
    """NVIDIA NIM thinking is off by default (fast direct <wheel_trace> replies)."""
    return os.environ.get("TEACHER_ENABLE_THINKING", "false").strip().lower() in {
        "1", "true", "yes", "on",
    }


def _reasoning_budget() -> int:
    try:
        return int(os.environ.get("TEACHER_REASONING_BUDGET", "1024"))
    except (TypeError, ValueError):
        return 1024


def _effective_max_tokens(url: str, max_tokens: int) -> int:
    # With thinking off, NIM emits the trace + answer directly; cap the
    # budget so a sample finishes in ~10-25s instead of timing out.
    if _is_nvidia_nim(url) and not _thinking_enabled():
        return min(max_tokens, 4096)
    return max_tokens


_TEACHER_TIMEOUT = httpx.Timeout(connect=30.0, read=180.0, write=30.0, pool=30.0)


async def call_teacher(client: httpx.AsyncClient, url: str, model: str,
                       messages: list[dict], temperature: float,
                       max_tokens: int) -> str:
    payload = {
        "model": model, "messages": messages,
        "temperature": temperature,
        "max_tokens": _effective_max_tokens(url, max_tokens),
        "stream": True,
    }
    if _is_nvidia_nim(url):
        # NIM: no OpenRouter `reasoning` field/headers. Disable hidden
        # thinking by default so the model emits <wheel_trace> + the final
        # answer directly; opt in via TEACHER_ENABLE_THINKING=true.
        if _thinking_enabled():
            payload["chat_template_kwargs"] = {"enable_thinking": True}
            payload["reasoning_budget"] = _reasoning_budget()
        else:
            payload["chat_template_kwargs"] = {"enable_thinking": False}
    elif "openrouter.ai" in url:
        # Reasoning teachers otherwise burn the whole token budget internally.
        payload["reasoning"] = {"effort": "low"}
    # Streamed SSE: chunks keep arriving, so long generations never hit a
    # premature ReadTimeout (client timeout is also 180s read / 30s connect).
    # NOTE: delta reasoning/scratch CoT is deliberately not distilled; only
    # the visible answer text is normalised into the contract.
    async with client.stream(
        "POST", url, json=payload, timeout=_TEACHER_TIMEOUT
    ) as resp:
        if resp.status_code >= 400:
            await resp.aread()
            resp.raise_for_status()
        if "text/event-stream" not in resp.headers.get("content-type", ""):
            await resp.aread()
            message = resp.json()["choices"][0]["message"]
            return normalize_assistant(message.get("content") or "")
        parts: list[str] = []
        async for line in resp.aiter_lines():
            if not line or not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if data == "[DONE]":
                break
            try:
                chunk = json.loads(data)
            except json.JSONDecodeError:
                continue
            choices = chunk.get("choices") or []
            if not choices:
                continue
            delta = choices[0].get("delta") or {}
            content = delta.get("content")
            if content:
                parts.append(content)
        return normalize_assistant("".join(parts))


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
                status = exc.response.status_code if exc.response is not None else "?"
                body = ""
                if exc.response is not None:
                    try:
                        body = (exc.response.text or "").strip()[:300]
                    except Exception:
                        body = ""
                if exc.response is not None and exc.response.status_code == 429 \
                        and rate_limit_hits < 8:
                    rate_limit_hits += 1
                    wait = _rate_limit_wait(exc, rate_limit_hits)
                    last_err = f"{type(exc).__name__}: HTTP 429 rate limited; waiting {wait:.0f}s"
                    print(f"[429] rate limited, waiting {wait:.0f}s (retry {rate_limit_hits}/8)")
                    await asyncio.sleep(wait)
                    continue
                last_err = f"{type(exc).__name__}: HTTP {status}: {exc}"
                if body:
                    last_err += f" - {body}"
                text = ""
            except Exception as exc:  # network, malformed JSON, etc.
                # str(exc) is blank for e.g. httpx.ReadTimeout; always name the class.
                last_err = f"{type(exc).__name__}: {exc}"
                text = ""
            problems = validate_assistant(text, user_prompt=prompt) if text else [last_err or "empty response"]
            if not problems:
                return text.strip()
            # Record the rejection reason so skip logs are never blank.
            last_err = "; ".join(problems)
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
                    + ". Rewrite it completely. Start your visible reply with "
                      "<wheel_trace> containing 2-5 sequential "
                      "`[Wheel Turn k/N - PHASE]:` steps from SCAN to PATCHED, "
                      "then </wheel_trace>, then the patched code/rule after it. "
                      "Every step must cite exact identifiers, the specific sink "
                      "or bypass edge case, why a naive fix fails, and the exact "
                      "resolving mechanism from this input — no generic or "
                      "placeholder steps. Keep the trace to ~120-300 tokens "
                      "total: shorten each step to 1-2 short sentences, and "
                      "replace any <...> placeholder token inside the steps "
                      "with the concrete identifier from this input. "
                      "Stay strictly defensive."},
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
    model = args.model or cfg.get("teacher_model", "nvidia/nemotron-3.5-lightning-30b-a3b")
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
    is_nvidia = _is_nvidia_nim(base_url)
    provider = "nvidia-nim" if is_nvidia else ("openrouter" if "openrouter.ai" in base_url else "custom")
    print(f"seeds={len(seeds)} tasks={len(tasks)} resume_skip={len(done & {t['source_id'] for t in tasks})} todo={len(todo)} model={model} url={url} provider={provider} enable_thinking={_thinking_enabled() if is_nvidia else 'n/a'}")
    if not todo:
        print("Nothing to do (all checkpointed). Use --overwrite to restart.")
        return 0

    semaphore = asyncio.Semaphore(args.concurrency)
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    # OpenRouter attribution headers are sent only to OpenRouter (never NIM).
    if "openrouter.ai" in base_url and not is_nvidia:
        # Optional OpenRouter attribution headers (sent only to OpenRouter).
        headers["HTTP-Referer"] = os.environ.get(
            "OPENROUTER_HTTP_REFERER", "https://github.com/MadB0i/mahoraga-sec"
        )
        headers["X-Title"] = "mahoraga-sec"
    temperature = float(ds_cfg.get("temperature", 0.8))
    max_tokens = _effective_max_tokens(base_url, int(ds_cfg.get("max_tokens", 8192)))
    max_retries = int(ds_cfg.get("max_retries", 4))
    started = time.time()
    written = 0

    async with httpx.AsyncClient(headers=headers, timeout=_TEACHER_TIMEOUT) as client:
        async def worker(task):
            nonlocal written
            try:
                assistant = await generate_one(
                    client, url, model, task["prompt"], TEACHER_SYSTEM_PROMPT,
                    temperature, max_tokens, max_retries, semaphore)
            except Exception as exc:
                print(f"[skip] {task['source_id']}: {type(exc).__name__}: {exc}", file=sys.stderr)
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
