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

# Mahoraga-4B-Nemotron-3.5-Distill-GGUF

A local, offline **defensive** application-security, code-auditing, and blue-team
engineering model. Mahoraga-4B is distilled from
**NVIDIA Nemotron-3.5-Lightning-30B-A3B** (`nvidia/nemotron-3.5-lightning-30b-a3b`,
via NVIDIA NIM) onto **Qwen/Qwen3-4B** and fine-tuned with QLoRA on a free
Kaggle GPU (T4 x2 / P100), single-device. Distributed as GGUF quantizations
for Ollama and llama.cpp.

> **Scope:** strictly defensive, authorized application security — vulnerability
> auditing, secure patching (OWASP Top 10 / CWE), infra & CI/CD hardening,
> defensive log triage, and detection-rule authoring (Sigma / YARA / Semgrep /
> Bandit). It does not provide exploit payloads or guardrail-removal content.

## Quickstart (Ollama)

```bash
ollama run hf.co/MadB0i/Mahoraga-4B-Nemotron-3.5-Distill-GGUF:Q4_K_M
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

## Training

- **Base:** `Qwen/Qwen3-4B` (loaded as `unsloth/Qwen3-4B-unsloth-bnb-4bit`)
- **Teacher:** NVIDIA Nemotron-3.5-Lightning-30B-A3B via NVIDIA NIM
  (`integrate.api.nvidia.com/v1`, thinking disabled for fast direct traces)
- **Method:** QLoRA SFT (`r=32`, `lora_alpha=64`, `use_rslora=True`, all linear
  projections, `use_gradient_checkpointing="unsloth"`, `max_seq_length=3072`,
  responses-only loss via Unsloth `train_on_responses_only`)
- **Schedule:** 3 epochs, LR `1.5e-4` cosine, warmup `0.08`, weight decay
  `0.01`, batch 1 × grad-accum 8, `fp16=True` / `bf16=False`, `adamw_8bit`;
  validation every 25 steps with best-checkpoint (`eval_loss`) selection
- **Data:** 582 strictly audited defensive AppSec ChatML samples (553 train /
  29 val) generated from 35 seed scenarios across 7 domains plus general
  fluency samples: 566 Nemotron-3.5 traces and 16 legacy DeepSeek-V4.1 traces
  that passed the identical audit (genuine-trace, boilerplate, dedup, and
  length checks). Dataset repo: `MadB0i/Mahoraga-Sec-Nemotron-3.5-Traces`.
- **Hardware:** Kaggle free GPU T4 x2 (single device pinned) / P100, ~30 GB RAM,
  no external drive dependency.

## Benchmarks

Placeholder — to be filled from `eval/run_eval.py` (30 defensive AppSec cases:
vulnerability-identification accuracy, secure-patch/rule quality, and
Wheel-Turn trace compliance for Base `Qwen3-4B` vs. Mahoraga-4B).

| Metric | Base Qwen3-4B | Mahoraga-4B |
|---|---|---|
| Vulnerability Identification Accuracy | TBD | TBD |
| Secure Patch / Rule Quality | TBD | TBD |
| Wheel-Turn Trace Compliance | TBD | TBD |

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
