---
license: apache-2.0
base_model: Qwen/Qwen3-4B
pipeline_tag: text-generation
language:
  - en
library_name: transformers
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

![Mahoraga-4B — Adaptive AppSec](https://raw.githubusercontent.com/MadB0i/mahoraga-sec/main/assets/mahoraga_banner.gif)

# Mahoraga-4B-Sec-Distill-GGUF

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

Published under the `MadB0i` namespace; if you fork this model, replace `MadB0i`
above with your own Hugging Face namespace when you push your GGUFs.
To package your own build instead, use the included `Modelfile`:

```bash
ollama create mahoraga-4b -f Modelfile
ollama run mahoraga-4b
```

## Quantization sizes (approx.)

| Quantization | File | Approx. size | Quality / use |
|---|---|---|---|
| Q4_K_M | `mahoraga-4b-q4_k_m.gguf` | ~2.5 GB | Default; best size/quality trade-off |
| Q5_K_M | `mahoraga-4b-q5_k_m.gguf` | ~2.9 GB | Slightly cleaner code output |
| Q8_0 | `mahoraga-4b-q8_0.gguf` | ~4.3 GB | Closest to the fine-tuned weights |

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

## Benchmarks

Placeholder — to be filled from `eval/run_eval.py` (40 cases: 30 vulnerable +
10 safe hard negatives; vulnerability-identification accuracy,
secure-patch/rule quality, Wheel-Turn trace compliance, and False-Positive
Rate on safe code for Base `Qwen3-4B` vs. Mahoraga-4B).

| Metric | Base Qwen3-4B | Mahoraga-4B |
|---|---|---|
| Vulnerability Identification Accuracy | TBD | TBD |
| Secure Patch / Rule Quality | TBD | TBD |
| Wheel-Turn Trace Compliance | TBD | TBD |
| False-Positive Rate (%) | TBD | TBD |

## Limitations & intended use

- Defensive tooling only; use on code/systems you are authorized to assess.
- Output is a draft for expert review — always run tests, scanners, and code
  review before shipping a patch or detection rule.
- May miss novel vulnerability classes; coverage follows the seed domains above.
- GGUF quants trade a small amount of fidelity for local size/speed; Q8_0 is
  recommended when memory allows.

## License

Apache-2.0. Base model `Qwen/Qwen3-4B` is likewise published under Apache-2.0;
please also observe the terms of any teacher-model outputs you use to retrain.
