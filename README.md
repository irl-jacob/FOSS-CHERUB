# FOSS-CHERUB

A local Python security and optional LLM diff reviewer for developers and GitHub Actions.

## Quickstart

Requires Git and Python 3.10 or newer. From this repository:

```sh
uv tool install .
foss-cherub review range --base HEAD~1 --head HEAD --output terminal --no-llm
mkdir -p .github/workflows && cp examples/workflows/foss-cherub.yml .github/workflows/foss-cherub.yml
```

Run the second command from the Git repository you want to review. The third command copies the example into the current repository. For another repository, copy the [workflow example](examples/workflows/foss-cherub.yml) there instead. It installs the reviewer from the planned `v1.0.0` tag and requires that tag to exist before it can run. Alternatively install with `pipx install .`.

## Review changes

```sh
foss-cherub review range --base origin/main --head HEAD --output json --no-llm
foss-cherub review range --base origin/main --head HEAD --output markdown
foss-cherub review range --base origin/main --head HEAD --fail-on high --no-llm
```

Review reads committed Git blobs, using the merge base to match the PR diff. JSON includes both resolved SHAs, the comparison SHA, changed files, coverage, findings, and notes outside changed lines. Markdown is suited to a PR summary. The command exits 0 after a completed review, including one with findings. Invalid revisions, Git errors, and runtime failures exit nonzero. An explicit `--fail-on high|medium|low` exits 2 when a finding meets the threshold.

Start `foss-cherub` in an interactive terminal to use the Textual workspace. Enter `/range origin/main HEAD --no-llm` for the same review engine. The existing scan, index, diff review, history, and correction workflows are also available.

## Optional inference

CLI and TUI reviews disable inference by default, even when credentials are configured. Use `--llm` (or the TUI Experimental AI switch) to opt in; `/range BASE HEAD --llm` enables range inference in the TUI. `--no-llm` remains supported. For range inference, also set the following environment variables for an OpenAI-compatible service you control or trust:

| Variable | Purpose |
| --- | --- |
| `FOSS_CHERUB_ENABLE_EXTERNAL_PROVIDER` | Must be `true` (or enabled in TUI Settings) before OpenAI-compatible inference is allowed |
| `FOSS_CHERUB_CHAT_BASE_URL` | Endpoint, e.g. `http://localhost:11434/v1` |
| `FOSS_CHERUB_CHAT_MODEL` | Model identifier |
| `FOSS_CHERUB_OPENAI_API_KEY` | Credential (use a placeholder for a local endpoint that requires no authentication) |

The equivalent `OPENAI_BASE_URL`, `OPENAI_MODEL`, and `OPENAI_API_KEY` are also recognized. Inference sends changed lines and relevant indexed code units to the chosen endpoint. Provider failure, timeout, or invalid observations are reported in coverage and the native findings are still returned. Model observations are suggestions for human review.

The example workflow uses `--no-llm`. For trusted branches, configure the endpoint/model as repository variables and the key as a GitHub Actions secret, then replace `--no-llm` with `--llm`. The workflow publishes one updatable summary for trusted same-repository PRs. Fork PRs and Dependabot PRs retain the report as a workflow artifact because their tokens can be read-only. Avoid granting a workflow running untrusted PR code access to write tokens or secrets.

## Scope and status

The v1.0.0 release candidate is a local/CI-only Python reviewer. It uses native AST rules for three weakness families (CWE-89, CWE-95, CWE-78), plus optional model observations about correctness and test gaps. Every item in the range findings list is anchored to an actual added or modified line. Broader native findings appear in notes. Unsupported or unparseable files are listed in coverage. No hosted GitHub App or stateful PR thread tracking is required.

Evidence retrieval is scoped to one repository and one captured indexed snapshot. Reviews keep that snapshot identity through saved history and JSON/SARIF export. The TUI displays saved review evidence rather than substituting the current working-tree file. Older reviews whose evidence scope is missing or mixed show an explicit incomplete-evidence diagnostic instead of that context.

All AI conclusions are **unverified suggestions**, including model confidence and apparent citations. A model cannot independently verify itself or clear a scanner finding. Unknown citations are discarded; retrieval errors appear in the review evaluation. The tested tiny models failed review-quality checks; this beta makes no claim of reliable AI vulnerability adjudication.

Scanner rules are deliberately narrow and cannot establish the absence of vulnerabilities. CWE classifications describe weakness categories. FOSS-CHERUB does not assign CVE IDs.

## Development

```sh
python -m pip install -e '.[dev]'
python -m tests.benchmark.scanner_accuracy
python -m unittest discover -s tests/unit
python -m unittest discover -s tests/integration
python -m unittest tests.test_migrations tests.test_foundation
```

The final local beta scope and verification results are recorded in the [completion plan](docs/FINAL_BETA_PLAN.md).

See [LICENSE](LICENSE), [contribution guidelines](CONTRIBUTING.md), the [performance plan](docs/SCANNER_PERFORMANCE.md), and [private security reporting](SECURITY.md). Release tagging and publication remain pending.
