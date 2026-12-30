# FOSS-CHERUB

**Local-first AI security scanner and diff reviewer with hybrid CRAG retrieval, zero-fabrication verification, and a beginner-friendly Textual TUI.**

[![CI](https://github.com/irl-jacob/FOSS-CHERUB/actions/workflows/beta.yml/badge.svg)](https://github.com/irl-jacob/FOSS-CHERUB/actions/workflows/beta.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Tag: v1.0.0](https://img.shields.io/badge/release-v1.0.0-0f172a)](https://github.com/irl-jacob/FOSS-CHERUB/tree/v1.0.0)

- **Hybrid CRAG retrieval pipeline:** Combines Tree-sitter AST symbol and call-graph extraction, SQLite FTS5 lexical search, and dense vector embeddings to gather cross-file context for security review.
- **Zero-fabrication AI verification:** Post-scan triage uses strict JSON Schema outputs across Gemini, OpenAI, Anthropic (native Messages API), Ollama, and local Qwen weights — dropping hallucinated line citations, falling back safely on refusals/truncation, and pairing findings with cached official MITRE CWE, NIST NVD, and OSV.dev references.
- **AI security & credential isolation:** Escapes prompt delimiters, redacts secrets before egress, enforces SSRF/loopback URL policy, keeps inference **off by default**, and stores API keys via env vars, session memory, OS keyring (`keyring` extra), or opt-in `0600` user files (never in repo CWD or `settings.json`).
- **Accessible TUI dashboard + CLI parity:** Opens on a Security Health Dashboard (`0:home`) with KPI cards, severity trend sparkline, plain-English `FindingCard` before/after fixes, a 5-step first-run setup wizard, WCAG 2.1 AA contrast styling, and opt-in Vim keybindings (`vim_mode`, off by default). CLI supports `terminal`, `json`, `markdown`, and `sarif`.

<p align="center">
  <img alt="FOSS-CHERUB Textual workspace showing a commit-range review" src="docs/assets/tui-preview.svg" width="100%" />
</p>

## Architecture at a Glance

1. **Deterministic static analysis (`scanner/`):** Native Python AST rules (plus optional multi-language rules via external scanners) flag risky patterns anchored strictly to source or diff lines.
2. **Repository intelligence (`crag/indexing/`, `crag/retrieval/`):** Tree-sitter parses functions, classes, imports, and call edges into SQLite snapshots; hybrid FTS5 + embedding retrieval pulls surrounding context across files.
3. **Optional plain-English AI verification (`app/services/verification_service.py`):** Evaluates redacted snippets around flagged lines under strict JSON Schema (`likely_vulnerable`, `likely_safe`, `needs_human_check`), validates `evidence_lines` against real source bounds, and keeps every AI verdict labeled `unverified`.
4. **Grounded advisory lookup (`app/services/advisory_lookup.py`):** Serves an offline CWE glossary (`crag/data/cwe_glossary.json`) and optionally enriches via read-through SQLite-cached MITRE CWE API v1, NIST NVD API 2.0, and OSV.dev API v1. Public CVEs are labeled strictly as *similar real-world examples — not a claim about your code*.

## Quickstart

Requires **Git** and **Python 3.10+**.

1. **Install** from this repository (`pipx install .` also works):

```sh
uv tool install .
# Optional: enable OS password vault storage for API keys
pip install -e '.[keyring]'
```

2. **Launch the interactive TUI** (walks through optional Gemini / OpenAI / Anthropic / Ollama / Offline setup on first run):

```sh
foss-cherub
```

3. **Or review a commit range from the CLI** inside any Git repository:

```sh
foss-cherub review range --base HEAD~1 --head HEAD --output terminal
```

## Outputs, Exit Codes & GitHub Actions

Range reviews read committed Git blobs using `merge-base(base, head)` so working-tree edits never pollute PR checks.

| Option / Exit | Behavior |
| --- | --- |
| `--output terminal \| json \| markdown \| sarif` | Rich report, machine-readable payload, PR summary comment, or GitHub-compliant SARIF |
| `--fail-on high \| medium \| low` | Exit `2` when any finding meets the severity threshold |
| Exit `0` | Completed review (even when findings exist, unless `--fail-on` triggers) |
| Exit `1` | Invalid revision, Git failure, or runtime error |

Copy the reusable workflow into `.github/workflows/foss-cherub.yml`:

```sh
mkdir -p .github/workflows && cp examples/workflows/foss-cherub.yml .github/workflows/foss-cherub.yml
```

> [!NOTE]
> The [workflow example](examples/workflows/foss-cherub.yml) runs offline (`--no-llm`), uploads `review.md` as an artifact, and upserts a single PR comment on same-repository non-Dependabot PRs (keeping fork PRs read-only).

## Optional LLM Providers

CLI and TUI workflows keep inference **disabled by default**, even when credentials exist in the environment. Pass `--llm` on the CLI, toggle **Experimental AI** in the TUI, or click **Check with AI** after setup.

> [!IMPORTANT]
> Every LLM verdict, summary, fix suggestion, and citation is an **unverified AI suggestion**. Models cannot clear deterministic scanner findings; refusals, timeouts, truncation, or invalid JSON degrade gracefully to `needs_human_check` while preserving scanner alerts.

<details>
<summary>Provider & environment variable configuration</summary>

| Variable | Purpose |
| --- | --- |
| `FOSS_CHERUB_CHAT_PROVIDER` | `none`, `gemini`, `openai`, `anthropic`, `ollama`, `openai-compat`, or `qwen-local` |
| `FOSS_CHERUB_CHAT_MODEL` | Model identifier (blank uses provider default; or `OPENAI_MODEL`) |
| `FOSS_CHERUB_CHAT_BASE_URL` | Endpoint URL for local/OpenAI-compatible providers (or `OPENAI_BASE_URL`) |
| `FOSS_CHERUB_ENABLE_EXTERNAL_PROVIDER` | Must be `true` (or enabled in onboarding/Settings) for cloud/external endpoints |
| `GEMINI_API_KEY` / `GOOGLE_API_KEY` | Google Gemini API key (`FOSS_CHERUB_GEMINI_API_KEY` takes precedence) |
| `OPENAI_API_KEY` | OpenAI / OpenAI-compatible API key (`FOSS_CHERUB_OPENAI_API_KEY` takes precedence) |
| `ANTHROPIC_API_KEY` | Anthropic API key (`FOSS_CHERUB_ANTHROPIC_API_KEY` takes precedence) |
| `FOSS_CHERUB_NVD_API_KEY` | Optional NIST NVD API key for higher advisory lookup rate limits |
| `FOSS_CHERUB_VIM_KEYS` | Set to `1` to enable optional Vim single-key shortcuts (`H/L`, `j/k`, `i`, `:`, `/`, `0-6`) |
| `FOSS_CHERUB_SKIP_ONBOARDING` | Set to `1` to bypass the first-run setup wizard |

Credentials resolve in order: environment variable → session memory → OS keyring → opt-in `0600` `~/.config/foss-cherub/credentials.json`.

</details>

## Honest Scope, Benchmarks & Limitations

- **Current focus is applied AI engineering, not custom model training:** This repo demonstrates hybrid CRAG retrieval, multi-provider structured LLM outputs, verification guardrails, prompt/egress security, and TUI systems engineering. It does *not* include fine-tuned weights (LoRA/SFT), learned rerankers, or statistical confidence calibration yet.
- **Small synthetic regression benchmark:** The bundled native Python benchmark (`python -m tests.benchmark.scanner_accuracy`) passes **6 fixtures / 7 TP / 0 FP / 0 FN (`precision: 1.0`, `recall: 1.0`)**. Treat that strictly as a regression smoke test — **not** as a large-scale ML or real-world CVE evaluation.
- **Live LLM evaluation gap:** The comparison harness exists in `tests/benchmark/ab_c_runner.py`, and live-model integration tests are skipped without a configured model. Large-scale comparative numbers (SAST-only vs. plain LLM vs. CRAG + verification across 50–100+ public CVEs, plus latency and cost per scan) are not yet published.
- **Small local models limitation:** `qwen2.5-coder:0.5b` and `1.5b` passed protocol/gating tests in [live validation](docs/LIVE_VALIDATION.md) but failed vulnerability-judgment and strict JSON formatting checks.
- **No fabricated CVEs:** `FOSSCHERUBScanner.query_cve_database()` always returns `[]`. CWEs classify weakness patterns only; MITRE/NVD CVEs are shown exclusively as *similar real-world examples (not a claim about your code)*, and dependency CVEs come only from exact package+version matches via OSV.dev.
- **Automated checks:** Latest verified local run passed **57 unit tests**, **89 integration tests (3 skipped for optional live models)**, and **9 migration/foundation tests**, plus `ruff check --select F,E7,W` on updated modules.

## Development & Verification

```sh
python -m pip install -e '.[dev]'
python -m tests.benchmark.scanner_accuracy
python -m unittest discover -s tests/unit
python -m unittest discover -s tests/integration
python -m unittest tests.test_migrations tests.test_foundation
```

## Documentation

[Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md) · [UX & LLM Verification Research](docs/UX_LLM_VERIFICATION_RESEARCH.md) · [Gap Analysis Research](docs/LLM_SECURITY_SCANNER_GAP_RESEARCH.md) · [Final Beta Scope](docs/FINAL_BETA_PLAN.md) · [Scanner Performance](docs/SCANNER_PERFORMANCE.md) · [Live Validation](docs/LIVE_VALIDATION.md) · [License (MIT)](LICENSE)
