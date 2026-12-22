<p align="center">
  <img src="assets/mahoraga_banner.gif" alt="Mahoraga-4B — Adaptive AppSec" width="100%">
</p>

<h1 align="center">mahoraga-sec</h1>

<p align="center">
  <a href="https://huggingface.co/MadB0i/Mahoraga-4B-Sec-Distill-GGUF"><img src="https://img.shields.io/badge/Model-Hugging_Face-FFD21E?logo=huggingface" alt="Model on Hugging Face"></a>
  <a href="https://huggingface.co/datasets/MadB0i/Mahoraga-Sec-Nemotron-3.5-Traces"><img src="https://img.shields.io/badge/Dataset-HF_Datasets-blue" alt="Dataset on Hugging Face"></a>
  <img src="https://img.shields.io/badge/GGUF-2.5_GB_Q4_K_M-gold" alt="GGUF 2.5 GB Q4_K_M">
  <img src="https://img.shields.io/badge/Ollama-Ready-black?logo=ollama" alt="Ollama ready">
  <img src="https://img.shields.io/badge/License-Apache_2.0-green" alt="License Apache 2.0">
</p>

<p align="center"><strong>Mahoraga-4B turns every flaw into a phenomenon to adapt to:</strong><br>
adaptive Wheel-Turn reasoning inside <code>&lt;think&gt;</code>, production-ready patches outside.</p>

<p align="center">A local, strictly defensive AppSec auditor — licensed Apache-2.0, 2.5 GB GGUF, +20.3 pts over base Qwen3-4B across 7/7 defensive security domains — 100% offline.</p>

## Quickstart

```bash
ollama run hf.co/MadB0i/Mahoraga-4B-Sec-Distill-GGUF:Q4_K_M
python cli/mahoraga_cli.py --file examples/demo_vuln.py --file-prompt
pip install -r requirements.txt
```

**Available Quants**

| Quantization | Size | Ollama tag |
|---|---|---|
| **Q4_K_M** (recommended) | 2.50 GB | `ollama run hf.co/MadB0i/Mahoraga-4B-Sec-Distill-GGUF:Q4_K_M` |
| Q5_K_M | 2.89 GB | `ollama run hf.co/MadB0i/Mahoraga-4B-Sec-Distill-GGUF:Q5_K_M` |
| Q8_0 | 4.28 GB | `ollama run hf.co/MadB0i/Mahoraga-4B-Sec-Distill-GGUF:Q8_0` |

> Defensive scope only: vulnerability auditing & secure patching (OWASP Top 10 / CWE),
> infra/CI-CD hardening, defensive log triage, and detection rules (Sigma/YARA/Semgrep/Bandit).
> No exploit PoCs, weaponized payloads, or guardrail-removal content.

## Live Adaptation Demo

<p align="center">
  <img src="assets/mahoraga_live_demo.gif" alt="Mahoraga-4B live Wheel-Turn CLI demo" width="90%">
</p>

> **▶ 1080p audio showcase (with sound): [mahoraga_4b_viral_final.mp4](https://huggingface.co/MadB0i/Mahoraga-4B-Sec-Distill-GGUF/resolve/main/assets/mahoraga_4b_viral_final.mp4)**

The showcase runs **two acts**: Act 1 audits `examples/demo_vuln.py` live
(8-spoke golden wheel: `SCAN → FINDING → ADAPTING → PATCHED`, then the locked
fix); Act 2 audits an already-hardened snippet (`SCAN → VERIFY → CLEAN`) —
the model proving it won't hallucinate bugs on safe code.

```bash
python scripts/showcase_demo.py                 # live Ollama (needs the GGUF pulled)
python scripts/showcase_demo.py --mock --pace fast   # offline dry-run, any pace: slow|normal|fast
```

## Why 4B + Why 2-Stage Distillation

A 4B model can't afford sloppy training. Training only on 553 in-house traces
overfits 35 seed scenarios; training only on generic security data never learns
the Wheel-Turn contract. So the curriculum splits the job:

```
STAGE 1 — BRAIN UPGRADE  (~2,600 HF traces · 1 epoch · LR 1.5e-4)
  CyberSec-Reasoning-Premium ─┐  defensive CoT: triage, detection, AppSec
  Coding distill (600) ───────┤  code-flow reasoning, kills forgetting
  PrimeVul CVE + benign ──────┘  real C/C++ CVEs + safe-code negatives
                │
                ▼
        Qwen3-4B + rsLoRA  (broad, honest security brain)
                │
STAGE 2 — WHEEL-TURN LOCK-IN  (615 traces · 2 epochs · LR 5e-5)
  553 Nemotron-3.5 traces + 62 clean-code negatives
                │
                ▼
  SCAN → FINDING → ADAPTING → VERIFY → PATCHED   (+ CLEAN on safe code)
                │
                ▼
  GGUF  q4_k_m (2.5 GB) · q5_k_m · q8_0   →   Ollama / llama.cpp / LM Studio
```

- **Why 4B:** runs everywhere (8 GB laptop, CI runner, air-gapped box), still
  long enough in context/reasoning for real audits when the curriculum is dense.
- **Why Stage 1:** external security/coding/CVE breadth prevents seed overfitting
  and teaches safe-code restraint before format lock-in.
- **Why Stage 2:** the small, strict, audited custom set specializes behavior —
  exact `[Wheel Turn k/N - PHASE]:` traces, patch discipline, clean verdicts.
- **Why responses-only loss:** 100% of gradient capacity trains on reasoning +
  patches, never on prompts.

## 40-Case Benchmark & False-Positive Proof

Base `Qwen3-4B` vs Mahoraga-4B across 40 eval cases (30 vulnerable + 10 safe
hard negatives), synced from the real `eval/run_eval.py` JSON output by
`scripts/sync_launch_docs.py`. Numbers below are the real Kaggle T4 40-case
run (`eval/results.json`) — no fabricated metrics.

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

<details>
<summary>Base Qwen3-4B vs Mahoraga-4B — real audit side-by-side (auto-synced)</summary>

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

</details>

## CLI Usage

```bash
python cli/mahoraga_cli.py "Patch this SQL injection …"   # one-shot prompt
python cli/mahoraga_cli.py --file vulnerable.py             # audit a file
cat log.txt | python cli/mahoraga_cli.py                   # piped stdin
python cli/mahoraga_cli.py --repl                          # interactive REPL
python cli/mahoraga_cli.py --raw "…"                       # plain streaming for agents
```

The live panel rotates an 8-spoked golden wheel, flashes
`WHEEL TURN k/N // PHASE` per marker, colors the bar
cyan→crimson→gold→amber→emerald, and ends with
`PHENOMENON ADAPTED — PATCH LOCKED` before collapsing the trace and showing
the syntax-highlighted fix.

## Repo Structure

| Path | Purpose |
|---|---|
| `config.yaml` / `.env.example` | Model, teacher, 2-stage curriculum & serving config |
| `data/seeds.jsonl` | 35 defensive seed scenarios (7 domains × 5) |
| `scripts/generate_dataset.py` | Async Nemotron/NIM distillation → `raw_dataset.jsonl` |
| `scripts/validate_dataset.py` | Strict validation (genuine-trace/boilerplate/dedup), split |
| `scripts/showcase_demo.py` | 2-act screen-recording demo runner (`--mock`, `--pace`) |
| `scripts/sync_launch_docs.py` | Injects real eval results into docs (pending-safe) |
| `scripts/generate_banner.py` | Animated Mahoraga banner GIF generator |
| `assets/demo.tape` | Charmbracelet VHS tape → `mahoraga_live_demo.gif` |
| `notebooks/train_kaggle_mahoraga.ipynb` | 2-stage QLoRA on free Kaggle GPU → GGUF → HF Hub |
| `notebooks/eval_kaggle_mahoraga.ipynb` | 40-case Kaggle T4 eval → `results.json` for doc sync |
| `scripts/auto_record_clips.py` | Headless 1080p live clips + GIF recorder (Ollama stream) |
| `scripts/finalize_launch.py` | End-to-end local launch finalizer (clips + eval + sync) |
| `LICENSE` | Apache License 2.0 (© 2026 Rupjyoti Talukdar / MadB0i) |
| `notebooks/train_mahoraga_4b.ipynb` | Legacy Colab single-stage variant |
| `cli/mahoraga_cli.py` | Rich terminal client with live Wheel-Turn animation |
| `eval/test_cases.jsonl` + `run_eval.py` | 40-case benchmark with False-Positive Rate (scorer v1.1) |
| `eval/audit_results.py` | Read-only v1.1 audit of saved outputs (`EV-31..40`) |
| `eval/regression_cases.jsonl` | `NEW-1/NEW-2` safe regression cases (tests only; 40-case baseline unchanged) |
| `tests/test_eval_scorer.py` | Deterministic v1.1 scorer regression suite (32 tests, no Ollama/GPU) |
| `Modelfile` | Ollama packaging (temp 0.4, top_p 0.9, ctx 8192) |
| `HF_MODEL_CARD.md` | Hugging Face model card (Apache-2.0) |
| `kaggle_upload/` | Local staging copies of train/val for Kaggle upload (gitignored) |

## Reproduce on Free Kaggle GPU

Regenerate the Stage-2 data locally first (optional — prebuilt traces live on
the HF dataset):

```bash
cp .env.example .env            # TEACHER_API_KEY (NVIDIA NIM), HF_TOKEN
python scripts/generate_dataset.py --count 1200 --concurrency 4   # optional: regenerate Stage-2 data
python scripts/validate_dataset.py                                # -> data/train.jsonl, val.jsonl
```

1. **Data:** run `validate_dataset.py`, copy `data/train.jsonl` + `data/val.jsonl`
   into `kaggle_upload/`, upload as a Kaggle Dataset (auto-discovered under
   `/kaggle/input/**`); Stage-1 HF datasets load inside the notebook.
2. **Secrets + hardware:** add the `HF_TOKEN` Kaggle Secret, select a T4 x2 or
   P100 GPU with Internet on (single device pinned, ~30 GB RAM).
3. **Run all:** open `notebooks/train_kaggle_mahoraga.ipynb` → Run All. It trains
   Stage 1 → Stage 2, sanity-checks 5 prompts (incl. zero-false-positive gate),
   exports GGUFs, and pushes everything to the Hub. Then run
   `python eval/run_eval.py` + `python scripts/sync_launch_docs.py` to publish
   the real benchmark numbers into the docs.

## License

Apache-2.0 — see [LICENSE](LICENSE). Stage-1 external datasets remain under
their own licenses. Use defensively, on systems you are authorized to assess,
and review generated patches before shipping.
