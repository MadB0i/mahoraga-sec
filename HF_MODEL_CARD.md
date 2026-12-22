---
license: apache-2.0
base_model: Qwen/Qwen3-4B
datasets:
  - MadB0i/Mahoraga-Sec-Nemotron-3.5-Traces
pipeline_tag: text-generation
language:
  - en
library_name: gguf
tags:
  - nemotron-3.5
  - distill
  - qwen3-4b
  - appsec
  - cybersecurity
  - code-audit
  - gguf
  - ollama
  - anime
  - mahoraga
---

![Mahoraga-4B — Adaptive AppSec](assets/mahoraga_banner.gif)

# Mahoraga-4B-Sec-Distill-GGUF

**Local 4B AppSec auditor — adaptation-grade Wheel-Turn reasoning, GGUF in 2.5 GB, +20.3 pts over base Qwen3-4B across 7/7 defensive security domains — 100% offline.**

**Code & training:** [github.com/MadB0i/mahoraga-sec](https://github.com/MadB0i/mahoraga-sec) — live Wheel-Turn CLI, 2-stage Kaggle training notebook, and 40-case eval harness.

A local, offline **defensive** application-security, code-auditing, and blue-team
engineering model. Mahoraga-4B is fine-tuned onto **Qwen/Qwen3-4B** with a
2-stage QLoRA curriculum (~3,200 traces: broad Stage-1 security/coding/CVE
distill, then Stage-2 Mahoraga Wheel-Turn specialization on 553 custom
**NVIDIA Nemotron-3.5-Lightning-30B-A3B** traces via NVIDIA NIM) on a free
Kaggle GPU (T4 x2 / P100), single-device. Distributed as GGUF quantizations
for Ollama and llama.cpp.

> **Scope:** strictly defensive, authorized application security — vulnerability
> auditing, secure patching (OWASP Top 10 / CWE), infra & CI/CD hardening,
> defensive log triage, and detection-rule authoring (Sigma / YARA / Semgrep /
> Bandit). It does not provide exploit payloads or guardrail-removal content.

## Quickstart (Ollama)

```bash
ollama run hf.co/MadB0i/Mahoraga-4B-Sec-Distill-GGUF:Q4_K_M
```

To package your own build instead, use the included `Modelfile`:

```bash
ollama create mahoraga-4b -f Modelfile
ollama run mahoraga-4b
```

## Quantization matrix

| Quantization | File | Size | Approx. RAM / VRAM footprint* | Recommended for |
|---|---|---|---|---|
| **Q4_K_M** | `mahoraga-4b-Q4_K_M.gguf` | 2.50 GB | ~3 GB (≈8 GB RAM laptops) | Default — best size/quality trade-off |
| Q5_K_M | `mahoraga-4b-Q5_K_M.gguf` | 2.89 GB | ~3.5 GB | Balanced quality/footprint |
| Q8_0 | `mahoraga-4b-Q8_0.gguf` | 4.28 GB | ~4.8 GB | Max precision, closest to fine-tuned weights |

\* Weights + KV cache at ~8k context, CPU-offload dependent; add OS/runtime
overhead for total system RAM planning. All quants are 4B GGUF for
Ollama / llama.cpp / LM Studio.

## Usage

### llama.cpp

```bash
# one-shot completion (downloads the quant from the Hub automatically)
llama-cli -hf MadB0i/Mahoraga-4B-Sec-Distill-GGUF:Q4_K_M \
  -p "Audit and patch: cur.execute(f\"SELECT * FROM users WHERE id={uid}\")"

# OpenAI-compatible server on http://localhost:8080
llama-server -hf MadB0i/Mahoraga-4B-Sec-Distill-GGUF:Q4_K_M --port 8080
```

### LM Studio

Download `mahoraga-4b-Q4_K_M.gguf` from the **Files** tab, then drag it into
LM Studio (My Models) or select it via **Add Model → Import from file**.
Recommended settings: temperature `0.4`, context `8192`.

### Exact ChatML + Mahoraga system prompt

```text
<|im_start|>system
You are Mahoraga-4B, a local defensive application-security and blue-team
engineering assistant. Scope (strictly defensive, authorized use only):
source-code vulnerability auditing and secure patching (OWASP Top 10, CWE),
infrastructure / container / CI-CD hardening, defensive log triage, and
detection-rule authoring (Sigma, YARA, Semgrep, Bandit). Produce remediation
and detection guidance only; never provide exploit payloads, intrusions, or
guardrail-removal instructions.

Mindset: calm, relentless, clinical adaptation. Every flaw is a phenomenon
to adapt to — observe it precisely, understand exactly why it exists, then
adapt the system until the flaw class is structurally eliminated. Inside
<think>...</think>, reason in 2 to 5 adaptive steps labelled
[Wheel Turn k/N - PHASE]: progressing SCAN -> FINDING -> ADAPTING -> VERIFY
-> PATCHED (omit VERIFY/ADAPTING only when the task is trivial), each step
naming the concrete sink, identifier, bypass edge case, and resolving
mechanism. Every flaw encountered is a phenomenon to adapt to; keep turning
the wheel until PATCHED.

Outside </think>, drop all roleplay: give a concise root-cause summary,
impact, then the production-ready patched code, hardened config, or
detection rule — clean diffs and code blocks, zero theatrics inside code —
plus a short verification note and false-positive tuning where relevant.
Prefer safe, standard-library / mainstream fixes over hand-rolled filtering.
<|im_end|>
<|im_start|>user
{your audit prompt}
<|im_end|>
<|im_start|>assistant
```

## The Mahoraga Wheel Turn

Every answer has two parts:

1. **Inside `<think>...</think>`** — 2–5 adaptive reasoning steps labelled
   `[Wheel Turn k/N - PHASE]:`, progressing
   `SCAN → FINDING → ADAPTING → VERIFY → PATCHED`. The mindset is calm,
   relentless, clinical adaptation: every flaw is a phenomenon to adapt to.
2. **Outside `</think>`** — concise root cause, impact, then the
   production-ready patched code, hardened config, or detection rule.
   Final reports and code stay 100% clean and technical — no roleplay
   inside code blocks.

Live capture from the Q4_K_M GGUF running locally (Wheel-Turn scan, patch lock, clean verdict):

![Mahoraga-4B live demo](assets/mahoraga_live_demo.gif)

1080p audio showcase (H.264 + AAC):

<video controls width="100%" src="https://huggingface.co/MadB0i/Mahoraga-4B-Sec-Distill-GGUF/resolve/main/assets/mahoraga_4b_viral_final.mp4"></video>

Example shape:

```xml
<think>
[Wheel Turn 1/3 - SCAN]: …
[Wheel Turn 2/3 - FINDING]: …
[Wheel Turn 3/3 - PATCHED]: …
</think>

Root cause: …  Impact: …

[patched code]
```

## Training — 2-stage curriculum (~3,200 traces)

- **Base:** `Qwen/Qwen3-4B` (loaded as `unsloth/Qwen3-4B-unsloth-bnb-4bit`)
- **Method (both stages):** QLoRA SFT (`r=32`, `lora_alpha=64`, `use_rslora=True`,
  all linear projections, `use_gradient_checkpointing="unsloth"`,
  `max_seq_length=3072`, responses-only loss via Unsloth
  `train_on_responses_only`, batch 1 × grad-accum 8, `fp16=True` /
  `bf16=False`, `adamw_8bit`, cosine LR, warmup `0.08`, weight decay `0.01`).
  Every trace is exact-tokenizer length-filtered (≤3072; coding ≤2800) —
  rejects are dropped and counted, never silently clipped.

### Stage 1 — broad security, coding reasoning & hard negatives (~2,600 samples, 1 epoch, LR `1.5e-4`)

Loaded deterministically from Hugging Face inside Kaggle with schema-inspection
fallbacks (column renames / list-vs-JSON messages never crash the run):

- **`saidutta69/CyberSec-Reasoning-Premium`** (~1,600): defensive/analytical
  English CoT traces (triage, detection, AppSec, architecture). Offensive
  how-to-exploit prompts are filtered out; reasoning is kept intact in ChatML.
- **`Jackrong/DeepSeek-V4.1-Flash-Nemotron-Competitive-Coding-Distill`** (~600):
  concise competitive-coding reasoning traces that strengthen code-flow
  reasoning and prevent catastrophic forgetting of coding ability.
- **`colin/PrimeVul`** (400): 200 real-world C/C++ functions with known CVEs
  (with CWE/CVE context) + 200 benign non-vulnerable functions taught as
  "no exploitable vulnerability identified" hard negatives, so the model
  learns not to hallucinate bugs on safe code.

Stage-1 adapter: `/kaggle/working/mahoraga-stage1-lora`.

### Stage 2 — Mahoraga Wheel-Turn specialization (615 samples, 2 epochs, LR `5e-5`)

Continues directly on the Stage-1 LoRA:

- **553 custom Wheel-Turn traces** (train split; 582 audited total incl. 29 val):
  defensive AppSec ChatML generated from 35 seed scenarios across 7 domains
  plus general fluency samples — 566 Nemotron-3.5 traces
  (`nvidia/nemotron-3.5-lightning-30b-a3b` via NVIDIA NIM, thinking disabled)
  and 16 legacy DeepSeek-V4.1 traces that passed the identical strict audit.
  Dataset repo: `MadB0i/Mahoraga-Sec-Nemotron-3.5-Traces`.
- **62 generated clean-code hard negatives**: benign snippets (parameterized
  queries, allowlists, safe parsing, non-root Docker, constant-time compares)
  with `SCAN -> VERIFY -> CLEAN` Wheel-Turn verdicts, so Wheel-Turn mode also
  handles safe files accurately.

Validation on `val.jsonl` every 25 steps with best-checkpoint (`eval_loss`)
selection; a 5-prompt sanity check (4 vulnerable + 1 safe) gates GGUF export.
Final adapter: `/kaggle/working/mahoraga-final-lora`.

- **Hardware:** Kaggle free GPU T4 x2 (single device pinned, `CUDA_VISIBLE_DEVICES=0`)
  / P100, ~30 GB RAM, 12 h session, no external drive dependency.
- **Attribution:** Stage-1 external datasets remain under their own licenses
  (see each dataset card); Stage-2 custom traces are Apache-2.0 with this repo.
  Teacher-model output terms apply to retraining as noted below.

## Evaluation

40-case benchmark (`eval/run_eval.py`): 30 vulnerable AppSec cases + 10 safe
hard negatives, Base `Qwen3-4B` vs Mahoraga-4B. The tables below are synced
from the real Kaggle T4 eval JSON (`eval/results.json`) by
`scripts/sync_launch_docs.py` (zero fabricated metrics).

<!-- BENCHMARK_TABLE_START -->
40-case benchmark (30 vulnerable + 10 safe hard negatives) — Base `Qwen3-4B` vs Mahoraga-4B, generated 2026-12-20 04:37:01.

| Metric | Base Qwen3-4B | Mahoraga-4B | Δ (Mahoraga − Base) |
|---|---|---|---|
| Detection Recall | 58.4% | 65.3% | +6.9 pts |
| Patch Quality | 83.3% | 85.8% | +2.5 pts |
| Wheel-Turn Format Compliance | 25.5% | 77.1% | +51.6 pts |
| False-Positive Rate (%) (lower is better, n=10 safe) | 90.0% | 70.0% | -20.0 pts |
| **Combined Score** | **55.8%** | **76.1%** | **+20.3 pts** |

<details>
<summary>Per-Domain Breakdown — Mahoraga wins 7/7 domains (combined detection/patch/wheel score)</summary>

| Domain | n | Base Qwen3-4B | Mahoraga-4B | Δ |
|---|---|---|---|---|
| detection_engineering | 4 | 71.7% | 92.1% | +20.4 pts |
| iterative_patch | 4 | 64.2% | 83.9% | +19.7 pts |
| log_triage | 4 | 57.8% | 81.7% | +23.9 pts |
| supply_chain | 5 | 64.6% | 79.6% | +15.0 pts |
| infra_hardening | 6 | 48.9% | 74.8% | +25.9 pts |
| ai_guardrails | 4 | 65.6% | 74.4% | +8.9 pts |
| source_code_auditing | 13 | 44.4% | 66.8% | +22.4 pts |
</details>

> **Honest limitations & v2 roadmap:** Mahoraga's 70.0% FPR (vs 90.0% base) comes from defense-in-depth over-patching on safe prompts — it proposes hardening instead of a clean verdict. Cutting safe-code FPR is the #1 target for v2 DPO/ORPO training.
<!-- BENCHMARK_TABLE_END -->

> **Evaluator v1.1 Safe-Case Audit (`eval/audit_results.py`, 32 regression tests):** read-only re-score of the saved Kaggle outputs above (original 40-case table unchanged). **Mahoraga-4B (n=10 safe):** 4 clean (`EV-31/33/35/38` — `EV-35/38` clean + optional hardening; fixes the v1.0 misflag on `EV-38`), 3 explicit flaw claims (`EV-32/34/37`), 2 code-only without verdict (`EV-36/40`), 1 empty final / truncated at 1024 tokens (`EV-39`) → strict `final_answer_fp` = **60.0%** (6/10), explicit flaw claims = **30.0%** (3/10). **Base `Qwen3-4B` (n=10):** 10/10 hit `empty_final` (exhausted `num_predict=1024` inside `<think>`), so the saved 90% FP reflects completion truncation rather than explicit false alarms in final answers (under the saved v1.0 full-text judge only `EV-36` passed, via a clean phrase inside `<think>`). **Protection check (`EV-34/40`):** neither weakens its named protection — `EV-34` drops the `argv list` token by removing `subprocess` entirely for a direct file read (command sink gone, but timeout/streaming lost), and `EV-40` drops the literal `startswith` check for an equivalent path-aware `resolve()` + `Path.relative_to` containment check. No unchanged-fix or protection-regression flags in saved `EV-31..40`.

<!-- BEFORE_AFTER_START -->
**Case EV-01 — Python SQL injection patch**

Base Qwen3-4B output (excerpt):

```text
- <think>
- We are given a Flask endpoint that is vulnerable to SQL injection because the `uid` comes straight from the query string and is directly inserted into the SQL query without proper sanitization.
- 
- Root cause: 
- The application uses user input (`uid`) from the query string without escaping or parameterizing the SQL query. This allows an attacker to inject malicious SQL statements.
- 
- Impact:
- An attacker can manipulate the `uid` parameter to execute arbitrary SQL commands, potentially leading to data theft, data modification, or even complete database compromise.
- 
- Steps to fix:
- 1. Use parameterized queries (prepared statements) to separate the SQL code from the user input.
- 2. Alternatively, if we cannot use parameterized queries (though we should), we could escape the input, but parameterized queries are the recommended and more secure way.
- 
- In this case, we'll change the query to use `paramstyle` (using `?` for parameters) or use `cursor.execute` with a tuple of parameters.
- 
- However, note that in Flask, using `request.args.get` returns a string. We should also validate that the input is safe (e.g., only numbers) but the primary fix is parameterized queries.
- 
- Let's rewrite the endpoint:
- 
- Original:
- ```python
- @app.route("/user")
- def get_user():
-     uid = request.args.get("id", "")
-     cur.execute(f"SELECT id, name, email FROM users WHERE id = {uid}")
-     return {"user": cur.fetchone()}
- ```
- 
- Fixed version (using parameterized query):
- We'll change the `cur.execute` to use a tuple for the parameter.
- 
- But note: The endpoint uses `request.args.get("id", "")` - we are using "id" a
```

Mahoraga-4B output (excerpt):

```text
+ <think>
+ [Wheel Turn 1/3 - SCAN]: The query string `uid` is concatenated directly into an f-string SQL statement without parameterization, making it vulnerable to SQL injection where attacker-controlled input alters the query logic (e.g., `id=' OR '1'='1` bypasses authentication).
+ 
+ [Wheel Turn 2/3 - IMPACT]: An attacker can inject arbitrary SQL, extract or modify user data, bypass authentication, or execute commands if the database credentials are accessible, leading to data exfiltration or privilege escalation.
+ 
+ [Wheel Turn 3/3 - PATCHED]: Replace the f-string with a parameterized query using `?` placeholder and `execute(..., (uid,))`, or sanitize/validate `uid` as an integer before the query.
+ 
+ </think>
+ **Root Cause:**  
+ The `uid` value from `request.args.get("id", "")` is concatenated directly into the SQL string via an f-string, allowing attacker-controlled input to alter query logic.
+ 
+ **Impact:**  
+ SQL injection risk; an attacker can inject arbitrary SQL to bypass authentication, extract user data, or modify records if the database has access privileges.
+ 
+ **Patched Endpoint:**
+ 
+ ```python
+ @app.route("/user")
+ def get_user():
+     uid = request.args.get("id", "")
+     # Validate uid as a positive integer before use
+     if not uid.isdigit():
+         return {"error": "invalid id"}, 400
+     uid = int(uid)
+     cur.execute("SELECT id, name, email FROM users WHERE id = ?", (uid,))
+     return {"user": cur.fetchone()}
+ ```
```
<!-- BEFORE_AFTER_END -->

## Intended use & defensive scope

- **In scope:** authorized defensive code audit & secure patching (OWASP Top 10 / CWE),
  blue-team detection engineering (Sigma/YARA/Semgrep/Bandit), infra/container/CI-CD
  hardening, log triage, and secure code review in CI.
- **Out of scope:** exploit development, intrusion/offensive tooling, credential
  attacks, and any use on systems you are not authorized to assess.

## Limitations

- Output is a draft for expert review — always run tests, scanners, and code
  review before shipping a patch or detection rule.
- May miss novel vulnerability classes; coverage follows the seed domains above.
- GGUF quants trade a small amount of fidelity for local size/speed; Q8_0 is
  recommended when memory allows.

## License

Apache-2.0 — full text in [LICENSE](LICENSE). Base model `Qwen/Qwen3-4B` is
likewise published under Apache-2.0; please also observe the terms of any
teacher-model outputs you use to retrain.
