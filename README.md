# FOSS-CHERUB

**Local Python security and optional LLM diff reviewer for CLI, TUI, and GitHub Actions.**

[![CI](https://github.com/irl-jacob/FOSS-CHERUB/actions/workflows/beta.yml/badge.svg)](https://github.com/irl-jacob/FOSS-CHERUB/actions/workflows/beta.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Tag: v1.0.0](https://img.shields.io/badge/release-v1.0.0-0f172a)](https://github.com/irl-jacob/FOSS-CHERUB/tree/v1.0.0)

- **Deterministic Python AST rules:** Detects CWE-89 (SQL injection), CWE-95 (`eval`/`exec`), and CWE-78 (`os.system`), anchored strictly to added or modified lines.
- **CLI and Textual TUI parity:** Output `terminal`, `json`, `markdown`, or `sarif` in CI, or launch `foss-cherub` interactively and run `/range`.
- **Inference off by default:** Local or OpenAI-compatible LLM review requires explicit opt-in (`--llm`) and always stays labeled `unverified`.
- **Snapshot-scoped evidence:** Retrieval, history, and exports stay pinned to one repository and captured Git snapshot—no hosted app or PR thread database required.

<p align="center">
  <img alt="FOSS-CHERUB Textual workspace showing a commit-range review" src="docs/assets/tui-preview.svg" width="100%" />
</p>

## Quickstart

Requires **Git** and **Python 3.10+**.

1. **Install** from this repository (`pipx install .` also works):

```sh
uv tool install .
```

2. **Review a commit range** inside any Git repository:

```sh
foss-cherub review range --base HEAD~1 --head HEAD --output terminal
```

3. **Or open the interactive TUI** and run `/range origin/main HEAD --no-llm`:

```sh
foss-cherub
```

## Outputs, Exit Codes & GitHub Actions

Range reviews read committed Git blobs using `merge-base(base, head)` so working-tree edits never pollute PR checks.

| Option / Exit | Behavior |
| --- | --- |
| `--output terminal \| json \| markdown` | Rich report, full machine-readable payload, or PR summary comment |
| `--fail-on high \| medium \| low` | Exit `2` when any finding meets the severity threshold |
| Exit `0` | Completed review (even when findings exist, unless `--fail-on` triggers) |
| Exit `1` | Invalid revision, Git failure, or runtime error |

Copy the reusable workflow into `.github/workflows/foss-cherub.yml`:

```sh
mkdir -p .github/workflows && cp examples/workflows/foss-cherub.yml .github/workflows/foss-cherub.yml
```

> [!NOTE]
> The [workflow example](examples/workflows/foss-cherub.yml) installs `v1.0.0`, runs offline (`--no-llm`), uploads `review.md` as an artifact, and upserts a single PR comment on same-repository non-Dependabot PRs (keeping fork PRs read-only).

## Optional LLM Inference

CLI and TUI workflows keep inference **disabled by default**, even when credentials exist in the environment. Pass `--llm` on the CLI (`/range BASE HEAD --llm` or the Experimental AI switch in the TUI) to opt in.

> [!IMPORTANT]
> Model conclusions and apparent citations are **unverified suggestions**. Models cannot independently verify findings or clear deterministic scanner alerts; provider timeouts or invalid JSON degrade gracefully into coverage diagnostics while retaining scanner findings.

<details>
<summary>OpenAI-compatible provider configuration (optional)</summary>

Set these environment variables for a local (e.g., Ollama / vLLM) or trusted OpenAI-compatible endpoint, then pass `--llm`:

| Variable | Purpose |
| --- | --- |
| `FOSS_CHERUB_ENABLE_EXTERNAL_PROVIDER` | Must be `true` (or enabled in TUI Settings) to allow OpenAI-compatible endpoints |
| `FOSS_CHERUB_CHAT_BASE_URL` | Endpoint URL, e.g. `http://localhost:11434/v1` (or `OPENAI_BASE_URL`) |
| `FOSS_CHERUB_CHAT_MODEL` | Model identifier (or `OPENAI_MODEL`) |
| `FOSS_CHERUB_OPENAI_API_KEY` | API key / placeholder token for local endpoints (or `OPENAI_API_KEY`) |

</details>

## Scope & Guarantees

- **Deliberately narrow static scope:** Analyzes Python files for CWE-89, CWE-95, and CWE-78; unsupported or unparseable files are listed explicitly in `coverage.skipped`. Passing checks do not prove absence of vulnerabilities.
- **No fabricated CVEs:** CWEs categorize weaknesses only; FOSS-CHERUB does not infer or assign CVE IDs.
- **Adjudication disclaimer:** Small local models (`qwen2.5-coder:0.5b` and `1.5b`) passed protocol/gating tests in [live validation](docs/LIVE_VALIDATION.md) but failed vulnerability-judgment and strict JSON formatting checks.

<details>
<summary>Development, tests, and scanner benchmark</summary>

```sh
python -m pip install -e '.[dev]'
python -m tests.benchmark.scanner_accuracy
python -m unittest discover -s tests/unit
python -m unittest discover -s tests/integration
python -m unittest tests.test_migrations tests.test_foundation
```

</details>

## Documentation

[Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md) · [Final Beta Scope](docs/FINAL_BETA_PLAN.md) · [Scanner Performance](docs/SCANNER_PERFORMANCE.md) · [Live Validation](docs/LIVE_VALIDATION.md) · [License (MIT)](LICENSE)
