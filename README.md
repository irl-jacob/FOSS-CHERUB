# FOSS-CHERUB

**Local-first AI security scanner and commit-range PR reviewer combining deterministic static analysis, hybrid CRAG retrieval, zero-fabrication LLM verification, and an interactive Textual TUI.**

[![CI](https://github.com/irl-jacob/FOSS-CHERUB/actions/workflows/beta.yml/badge.svg)](https://github.com/irl-jacob/FOSS-CHERUB/actions/workflows/beta.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Release: v1.0.0](https://img.shields.io/badge/release-v1.0.0-0f172a)](https://github.com/irl-jacob/FOSS-CHERUB/tree/v1.0.0)

<p align="center">
  <img alt="FOSS-CHERUB v1.0.0 3-pane PR and commit-range review TUI showing changed files, unified diff with flagged line, and suggested remediation" src="docs/assets/tui-preview.svg" width="100%" />
</p>

Most AI code reviewers are thin API wrappers that hallucinate line numbers, invent CVEs, or upload raw secrets. **FOSS-CHERUB** treats LLMs as untrusted assistants behind deterministic static analysis, strict JSON Schema validation, secret redaction, and read-only Git snapshot isolation.

- **Deterministic SAST core:** Python `ast`, Tree-sitter grammars (Python, JS/TS, Java, C, C++), secret regexes (`CWE-798`), and GitHub Actions workflow checks (`CWE-94`, `CWE-284`) anchored strictly to changed lines.
- **Hybrid CRAG retrieval:** SQLite FTS5 lexical search, Tree-sitter symbol/call-graph edges, and optional dense embeddings retrieve cross-file context without requiring a hosted vector database.
- **Zero-fabrication AI verification:** Optional structured JSON Schema triage across Gemini, OpenAI, Anthropic (native Messages API), Ollama, and local Qwen weights — dropping hallucinated `evidence_lines`, falling back safely on refusals/truncation, and looking up real CWE/CVE references from MITRE CWE, NIST NVD, and OSV.dev.
- **One-command Docker menu & CLI/TUI parity:** Run `./cherub.sh` with zero local setup or flags, or export `terminal`, `json`, `markdown`, and GitHub-compliant `sarif` in CI.

## Architecture

```mermaid
flowchart LR
    A["Git Snapshot / Repo"] --> B["Deterministic SAST\n(AST + Tree-sitter + Secrets)"]
    A --> C["CRAG Indexer\n(Symbols + Call Graph + FTS5)"]
    B --> D["Finding & Diff\nContext Builder"]
    C --> D
    D --> E{"Optional LLM?\n(Off by default)"}
    E -- "No / Missing Key" --> F["Fallback Mode\n(Static Suite + GHA Export)"]
    E -- "Opt-in" --> G["Secret Redaction &\nPrompt Isolation"]
    G --> H["Multi-Provider Adapter\n(Gemini / OpenAI / Anthropic / Ollama)"]
    H --> I["Strict JSON Schema &\nCitation Line Validator"]
    B --> J["Advisory Lookup\n(Offline CWE + MITRE / NVD / OSV)"]
    I --> J
    F --> K["CLI / SARIF / 4-View TUI"]
    J --> K
```

## Quickstart

### Option 1: Docker Interactive Menu (recommended — zero setup, no flags)

```sh
./cherub.sh
```

Auto-builds the non-root `foss-cherub:1.0.0` container on first run, mounts `$PWD` (or pass `/path/to/repo`), and opens a numbered menu (`1–6`) covering the 4-view PR reviewer, full workspace dashboard, quick folder scan, SARIF export, GitHub Action export, and fallback scanner suite.

```sh
docker compose run --rm foss-cherub
```

### Option 2: Local Install

Requires **Git** and **Python 3.10+**:

```sh
uv tool install .
```

Launch the interactive menu or jump directly into a commit-range review:

```sh
foss-cherub menu
```

```sh
foss-cherub review range --base HEAD~1 --head HEAD --tui
```

```sh
foss-cherub review range --base HEAD~1 --head HEAD --output terminal
```

## TUI Tour

Inside the 4-view commit-range TUI, press **`Tab`** to cycle views, **`Enter`** on any finding to open the centered remediation modal (Before/After diff, root cause, checklist, patch apply/copy/ignore), **`e`** to export `foss-cherub.sarif`, **`w`** to write `.github/workflows/foss-cherub.yml`, and **`q`** to quit. Both file writes confirm before overwriting.

<details>
<summary>More real TUI screenshots (Audit Dashboard &amp; Fallback / GitHub Action Export)</summary>

**View 2 — Commit-Range & Release Audit Summary Dashboard**

<img alt="FOSS-CHERUB commit-range audit summary dashboard" src="docs/assets/tui-dashboard.svg" width="100%" />

**View 4 — Deterministic Fallback & GitHub Action Workflow Export**

<img alt="FOSS-CHERUB inference-disabled fallback view with static scanner suite and GitHub Action YAML preview" src="docs/assets/tui-fallback.svg" width="100%" />

</details>

## Engineering Decisions & Trade-offs

- **Deterministic fallback over silent LLM failures:** If inference is disabled, an API key is missing, or a provider times out/refuses/truncates JSON, the scanner routes cleanly to View 4 (amber fallback banner) and never clears static findings.
- **SQLite FTS5 + AST over a hosted vector DB:** Keeps the entire tool local-first, zero-daemon, snapshot-pinned, and inspectable with standard SQLite tooling.
- **Immutable Git blob reads (`merge-base`):** Range reviews inspect committed blobs via `git cat-file`, preventing uncommitted working-tree edits from polluting PR checks.
- **Explicit trust boundaries:** All AI conclusions remain permanently marked `verification_status="unverified"`, and `FOSSCHERUBScanner.query_cve_database()` always returns `[]`. Public CVEs fetched from MITRE/NVD are labeled strictly as *similar real-world examples — not a claim about your code*.
- **Safe credential handling:** Keys resolve in order `env var → session memory → OS keyring (optional extra) → opt-in 0600 ~/.config/foss-cherub/credentials.json` — never stored inside a repository or `settings.json`.

## Verification & Honest Evaluation Scope

| Check | Result | Notes |
| --- | --- | --- |
| Unit tests (`tests/unit`) | **57 passed** | Adapters, secret store, advisory cache, verification guardrails |
| Integration tests (`tests/integration`) | **89 passed, 3 skipped** | Skips are optional live-model tests; covers CLI, TUI, range review, SSRF/egress |
| Migrations & foundation | **9 passed** | Transactional SQLite schema migrations v1–v5 |
| Linter (`ruff check --select F,E7,W`) | **All checks passed** | Zero unused imports/variables across `app/`, `crag/`, `scanner/`, `db/` |
| Native Python accuracy benchmark | **6 fixtures, 7 TP, 0 FP, 0 FN** | Smoke/regression test only (`precision: 1.0`, `recall: 1.0`) — **not** an ML benchmark |
| Docker build & smoke tests | **Passed** | `139 MB` compressed, non-root `uid=1000`, `:ro` SARIF `2.1.0`, PTY menu & headless TUI |

> [!IMPORTANT]
> **What this project proves — and what it does not:** FOSS-CHERUB demonstrates **applied AI engineering** (hybrid CRAG retrieval, structured multi-provider LLM orchestration, verification guardrails, prompt/egress hardening, containerization, and accessible TUI design). It does **not** yet include custom fine-tuned weights, statistical confidence calibration plots, or a 50–100+ real-CVE live comparison (`tests/benchmark/ab_c_runner.py` is built and awaiting large-scale runs). Small local models (`qwen2.5-coder:0.5b`, `1.5b`) passed protocol tests in [live validation](docs/LIVE_VALIDATION.md) but failed vulnerability-judgment and strict JSON formatting checks. Additionally, `gitleaks`, `bandit`, and `semgrep` are availability-checked on `PATH` in View 4 and are **not** bundled or auto-executed.

## CLI, Outputs & Exit Codes

| Option / Exit | Behavior |
| --- | --- |
| `--output terminal \| json \| markdown \| sarif` | Rich report, JSON payload, PR comment Markdown, or GitHub-compliant SARIF 2.1.0 |
| `--fail-on high \| medium \| low` | Exit `2` when any finding meets the severity threshold |
| `--tui` / `--fallback` | Launch the 4-view TUI directly (or force View 4 static-only fallback) |
| Exit `0` / `1` | `0` completed review; `1` invalid ref, Git failure, or runtime error |

<details>
<summary>Optional LLM provider configuration &amp; environment variables</summary>

Inference is **disabled by default**, even when credentials exist. Opt in with `--llm`, the TUI switch, or the interactive menu.

| Variable | Purpose |
| --- | --- |
| `FOSS_CHERUB_CHAT_PROVIDER` | `none`, `gemini`, `openai`, `anthropic`, `ollama`, `openai-compat`, or `qwen-local` |
| `FOSS_CHERUB_CHAT_MODEL` | Model identifier (blank uses provider default; alias: `OPENAI_MODEL`) |
| `FOSS_CHERUB_CHAT_BASE_URL` | Endpoint URL for local/OpenAI-compatible providers (alias: `OPENAI_BASE_URL`) |
| `FOSS_CHERUB_ENABLE_EXTERNAL_PROVIDER` | Must be `true` to allow cloud or OpenAI-compatible endpoints |
| `GEMINI_API_KEY` / `GOOGLE_API_KEY` | Google Gemini key (`FOSS_CHERUB_GEMINI_API_KEY` takes precedence) |
| `OPENAI_API_KEY` | OpenAI / compatible key (`FOSS_CHERUB_OPENAI_API_KEY` takes precedence) |
| `ANTHROPIC_API_KEY` | Anthropic key (`FOSS_CHERUB_ANTHROPIC_API_KEY` takes precedence) |
| `FOSS_CHERUB_NVD_API_KEY` | Optional NIST NVD key for higher advisory lookup rate limits |
| `FOSS_CHERUB_VIM_KEYS` | Set to `1` to enable optional Vim keys in the full workspace TUI |
| `FOSS_CHERUB_SKIP_ONBOARDING` | Set to `1` to bypass the first-run setup wizard |

</details>

<details>
<summary>GitHub Actions &amp; direct Docker CI commands</summary>

Copy the reusable workflow into `.github/workflows/foss-cherub.yml` (runs offline with `--no-llm`, uploads `review.md` + `foss-cherub.sarif`, and keeps fork PRs read-only):

```sh
mkdir -p .github/workflows && cp examples/workflows/foss-cherub.yml .github/workflows/foss-cherub.yml
```

Run read-only SARIF export in CI with Docker:

```sh
docker run --rm -v "$PWD:/workspace:ro" foss-cherub:1.0.0 \
  review range --base HEAD~1 --head HEAD --output sarif --no-llm > foss-cherub.sarif
```

Connect the container to a host-side Ollama server (Linux `host-gateway`):

```sh
docker run --rm -it --add-host=host.docker.internal:host-gateway -v "$PWD:/workspace" \
  -e FOSS_CHERUB_CHAT_PROVIDER=ollama \
  -e FOSS_CHERUB_CHAT_BASE_URL=http://host.docker.internal:11434 \
  foss-cherub:1.0.0 tui --range --llm
```

</details>

<details>
<summary>Local development &amp; running tests</summary>

```sh
python -m pip install -e '.[dev]'
python -m ruff check --select F,E7,W app crag scanner db
python -m unittest discover -s tests/unit
python -m unittest discover -s tests/integration
python -m unittest tests.test_migrations tests.test_foundation
python -m tests.benchmark.scanner_accuracy
```

</details>

## Documentation

[Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md) · [UX & LLM Verification Research](docs/UX_LLM_VERIFICATION_RESEARCH.md) · [Gap Analysis Research](docs/LLM_SECURITY_SCANNER_GAP_RESEARCH.md) · [Live Validation](docs/LIVE_VALIDATION.md) · [Scanner Performance](docs/SCANNER_PERFORMANCE.md) · [Final Beta Scope](docs/FINAL_BETA_PLAN.md) · [License (MIT)](LICENSE)
