![Mahoraga-4B — Adaptive AppSec](assets/mahoraga_banner.gif)

# mahoraga-sec

**Mahoraga-4B-Sec-Distill-GGUF** — a local, offline,
strictly defensive AppSec / code-auditing / blue-team LLM fine-tuned onto
`Qwen/Qwen3-4B` with a 2-stage curriculum (~3,200 traces: Stage-1 broad
security/coding/CVE distill, then Stage-2 Wheel-Turn specialization on
553 custom NVIDIA Nemotron-3.5 traces via NIM), trainable on a free Kaggle
GPU (T4 x2 / P100, single device) and served locally via Ollama/GGUF.

```bash
ollama run hf.co/MadB0i/Mahoraga-4B-Sec-Distill-GGUF:Q4_K_M
```

> Defensive scope only: vulnerability auditing & secure patching (OWASP Top 10),
> infra/CI-CD hardening, defensive log triage, and detection rules
> (Sigma/YARA/Semgrep/Bandit). No exploit PoCs, weaponized payloads, or
> guardrail-removal content.

Every answer follows the **Mahoraga Wheel Turn**: 2–5 adaptive steps inside
`<think>...</think>` labelled `[Wheel Turn k/N - PHASE]:`
(`SCAN → FINDING → ADAPTING → VERIFY → PATCHED`), then a clean, parseable
report + production-ready patch outside `</think>`. The mindset inside the
trace is calm, relentless, clinical adaptation — every flaw is a phenomenon
to adapt to — while final reports, diffs, and code stay 100% clean.

## Architecture

```
seeds.jsonl (35 scenarios, 7 domains)
        │
        ▼
scripts/generate_dataset.py ──(Nemotron-3.5 teacher via NVIDIA NIM, streamed,
        │                      thinking off, backoff, checkpoint/resume,
        │                      format repair)
        ▼
data/raw_dataset.jsonl ──► scripts/validate_dataset.py
                                │  ChatML + <think>/Wheel-Turn checks,
                                │  boilerplate/dedup, 95/5 split
                                ▼
                    data/train.jsonl · data/val.jsonl
                                │
notebooks/train_kaggle_mahoraga.ipynb   (Kaggle T4 x2/P100, 2-stage SFT:
        │                            Stage 1 broad HF distill ~2,600/1ep LR1.5e-4
        │                            → Stage 2 Wheel-Turn 615/2ep LR5e-5, rsLoRA,
        │                            responses-only, best-checkpoint selection)
        ▼
GGUF quants (q4_k_m · q5_k_m · q8_0) ──► Hugging Face Hub
        │
        ├── Modelfile  →  ollama create / ollama run hf.co/…
        ├── cli/mahoraga_cli.py  (live Wheel-Turn terminal client)
        └── eval/run_eval.py     (Base Qwen3-4B vs Mahoraga-4B benchmark)
```

## Quickstart

```bash
# 0. Setup
cp .env.example .env          # fill TEACHER_API_KEY (NVIDIA NIM), HF_TOKEN, repo ids
pip install -r requirements.txt

# 1. Generate + validate distillation data (checkpointed, resumable)
python scripts/generate_dataset.py --count 1200 --concurrency 4
python scripts/validate_dataset.py            # → data/train.jsonl, val.jsonl

# 2. Kaggle upload staging (drag-and-drop ready)
#    kaggle_upload/train.jsonl + val.jsonl → kaggle.com/datasets → Upload
#    then: New Notebook → Import from GitHub / upload
#    notebooks/train_kaggle_mahoraga.ipynb (T4 x2/P100, ~30 GB RAM, no Drive)

# 3. Run locally with Ollama
ollama pull hf.co/MadB0i/Mahoraga-4B-Sec-Distill-GGUF:Q4_K_M
# …or package your own build:
ollama create mahoraga-4b -f Modelfile

# 4. Evaluate
python eval/run_eval.py       # → eval/results.md comparison table
```

## CLI usage

```bash
python cli/mahoraga_cli.py "Patch this SQL injection …"   # one-shot prompt
python cli/mahoraga_cli.py --file vulnerable.py             # audit a file
cat log.txt | python cli/mahoraga_cli.py                   # piped stdin
python cli/mahoraga_cli.py --repl                          # interactive REPL
python cli/mahoraga_cli.py --raw "…"                       # plain streaming
```

The client streams against Ollama (`http://localhost:11434`, auto-detected) or
any OpenAI-compatible server (`--backend openai --host http://localhost:8080`).
A golden 8-spoked Dharma Wheel rotates in the live panel and flashes
`WHEEL TURN k/N // PHASE` as each marker arrives; the color-coded bar runs
SCAN (slate/cyan) → FINDING (crimson) → ADAPTING (gold) → VERIFY (amber) →
PATCHED (emerald) and ends with `PHENOMENON ADAPTED — PATCH LOCKED`. The
reasoning then collapses (dimmed, `--show-think` to expand) and the final
patch renders with syntax highlighting. `--raw` preserves plain streaming
for piping into scripts/agents.

## Repository layout

| Path | Purpose |
|---|---|
| `config.yaml` / `.env.example` | Model, teacher, LoRA, training & serving config |
| `data/seeds.jsonl` | 35 defensive seed scenarios (7 domains × 5) |
| `scripts/generate_dataset.py` | Async Nemotron/NIM distillation → `raw_dataset.jsonl` |
| `scripts/validate_dataset.py` | Strict validation, dedup, 95/5 split |
| `scripts/generate_banner.py` | Animated Mahoraga banner GIF generator (Pillow) |
| `notebooks/train_kaggle_mahoraga.ipynb` | Kaggle T4 x2/P100 QLoRA training → GGUF → HF Hub |
| `notebooks/train_mahoraga_4b.ipynb` | Legacy Colab variant (repo IDs updated) |
| `cli/mahoraga_cli.py` | Rich terminal client with live Wheel-Turn animation |
| `eval/test_cases.jsonl` + `run_eval.py` | 40-case (30 vulnerable + 10 safe) Base-vs-Mahoraga benchmark with False-Positive Rate |
| `Modelfile` | Ollama packaging (temp 0.4, top_p 0.9, ctx 8192) |
| `HF_MODEL_CARD.md` | Hugging Face model card (Apache-2.0) |
| `kaggle_upload/` | Local staging copies of train/val for Kaggle upload (gitignored) |

## Configuration highlights

- Base: `unsloth/Qwen3-4B-unsloth-bnb-4bit` (`Qwen/Qwen3-4B` upstream) · Teacher:
  `nvidia/nemotron-3.5-lightning-30b-a3b` via NVIDIA NIM (`TEACHER_BASE_URL`)
- Models: `MadB0i/Mahoraga-4B-Sec-Distill-GGUF` ·
  Dataset: `MadB0i/Mahoraga-Sec-Nemotron-3.5-Traces`
- QLoRA (both stages): `r=32`, `lora_alpha=64`, `use_rslora=True`, all linear
  projections, `use_gradient_checkpointing="unsloth"`, `max_seq_length=3072`
  (exact token-length filtering, never clipped), `train_on_responses_only`
- 2-stage curriculum (~3,200 traces): Stage 1 broad distill from
  `saidutta69/CyberSec-Reasoning-Premium` (~1,600 defensive CoT),
  `Jackrong/DeepSeek-V4.1-Flash-Nemotron-Competitive-Coding-Distill` (~600
  coding traces), and `colin/PrimeVul` (200 CVE-vulnerable + 200 benign
  C/C++) — 1 epoch, LR `1.5e-4`; Stage 2 continues on the Stage-1 adapter
  with 553 custom Nemotron-3.5 Wheel-Turn traces + 62 generated clean-code
  hard negatives — 2 epochs, LR `5e-5`, eval+save every 25 steps with
  best-checkpoint (`eval_loss`) selection. Batch 1 × grad-accum 8,
  `adamw_8bit`, `fp16=True` / `bf16=False`, no Drive dependency.

## License

Apache-2.0 (see `HF_MODEL_CARD.md`). Use defensively, on systems you are
authorized to assess, and review generated patches before shipping.
