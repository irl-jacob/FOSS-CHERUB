<h1 align="center">FOSS-CHERUB</h1>

<p align="center">
  <strong>Local-first AI-powered code review and vulnerability scanner with AST analysis and Corrective RAG</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.10+-blue?style=flat-square&logo=python" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/database-SQLite-003B57?style=flat-square&logo=sqlite" alt="SQLite">
  <img src="https://img.shields.io/badge/frontend-Next.js%2016-black?style=flat-square&logo=next.js" alt="Next.js">
</p>

---

## Product Vision

FOSS-CHERUB is a local-first security scanning and code review platform designed to run on a developer workstation without mandatory cloud services, databases, or microservices. It combines static analysis (Semgrep + multi-language tree-sitter AST & taint tracking) with a Corrective Retrieval-Augmented Generation (CRAG) pipeline and configurable local or hosted LLMs.

---

## Architecture (Local-First)

- **Zero-config SQLite persistence** (`db/adapter.py`, `db/migrations.py`, `schema.sql`): Stores repositories, snapshots, scans, findings, AST code units, symbols, import/call edges, embeddings, FTS5 full-text index, and retrieval evaluation logs in a single local SQLite file (`foss_cherub.db` by default). Automatic schema backups and transactional migrations run on connection.
- **Static & Taint Scanner** (`scanner/foss_scanner.py`): Combines Semgrep rules, tree-sitter AST parsing and multi-language taint tracking (Python, JavaScript/TypeScript, Java, C, C++), and optional local Qwen2.5-Coder inference.
- **CRAG Subsystem** (`crag/`):
  - **AST-aware indexing** (`crag/indexing/`): Git-aware incremental indexing, tree-sitter unit/symbol/call/import extraction, and SQLite FTS5 sync.
  - **Hybrid retrieval & RRF fusion** (`crag/retrieval/`): Lexical (FTS5), semantic (embeddings), structural (call/import graph), and historical (git) retrieval paths combined via Reciprocal Rank Fusion.
  - **Evaluation, correction & refinement** (`crag/evaluation/`, `crag/refinement/`, `crag/pipeline.py`): Evaluates retrieval quality (`CORRECT` / `AMBIGUOUS` / `INCORRECT`), runs bounded corrective rounds, refines context within token budgets, and composes grounded LLM reviews (`crag/review.py`).
- **CLI** (`cli/__main__.py`): Entrypoint `foss-cherub` (`python -m cli`) for `index`, `scan`, `review-diff`, `review-finding`, `config`, and `calibrate`.
- **Web Dashboard** (`backend/api.py` + `foss-cherub-ui/`): FastAPI backend on `127.0.0.1:8082` and Next.js 16 / React 19 UI on `http://localhost:3002`.

---

## Installation & Setup

### Prerequisites

- Python `3.10+`
- Node.js `18+` & `npm` (for the web UI)
- Optional: `semgrep` CLI, `ollama` (for local LLM inference)

### Backend & CLI Setup

```bash
python3 -m venv .venv
source .venv/bin/activate

# Core dependencies
pip install -r requirements.txt
pip install -e .

# Optional LLM inference extras (install only what you need):
pip install -e ".[ollama]"      # Ollama client
pip install -e ".[openai]"      # OpenAI-compatible client
pip install -e ".[local-llm]"   # transformers + torch (Qwen2.5-Coder)
pip install -e ".[dev]"         # pytest, ruff, black, mypy
```

### Frontend Setup

```bash
cd foss-cherub-ui
npm ci
npm run build   # verify production build
```

### Quick Start (Web Dashboard)

```bash
bash start-all.sh
# Frontend: http://localhost:3002
# Backend:  http://127.0.0.1:8082 (Swagger docs at /docs)
```

---

## CLI Usage

```bash
# Inspect active configuration
python -m cli config

# Index a repository into the local SQLite CRAG index
python -m cli index /path/to/repo

# Run static + model scan
python -m cli scan /path/to/repo --model-path /path/to/model

# Diff-driven code review (Workflow A)
python -m cli review-diff /path/to/repo --diff-file changes.diff

# Finding-driven investigation (Workflow B)
python -m cli review-finding /path/to/repo --finding-json finding.json

# Calibrate retrieval thresholds from evaluation logs
python -m cli calibrate /path/to/repo
```

---

## Configuration & Model Providers

All configuration is via environment variables (see `crag/config.py`):

| Variable | Description | Default |
| :--- | :--- | :--- |
| `FOSS_CHERUB_DB_PATH` | SQLite database file path | `foss_cherub.db` |
| `FOSS_CHERUB_AUTHORIZED_ROOTS` | Comma-separated allowed repo roots (empty = allow current paths) | `""` |
| `FOSS_CHERUB_API_TOKEN` | Bearer token required for state-changing API requests | unset |
| `FOSS_CHERUB_MODEL_PATH` | Local fine-tuned Qwen model directory for `FOSSCHERUBScanner` | `data_processing/merged_model` |
| `FOSS_CHERUB_CHAT_PROVIDER` | CRAG chat provider (`ollama`, `openai`, `qwen`) | `ollama` |
| `FOSS_CHERUB_CHAT_MODEL` | Chat model name | `qwen2.5-coder:7b` |
| `FOSS_CHERUB_EMBEDDING_PROVIDER` | Embedding provider (`ollama`, `openai`, `sentence-transformers`) | `ollama` |
| `FOSS_CHERUB_EMBEDDING_MODEL` | Embedding model name | `nomic-embed-text` |
| `FOSS_CHERUB_OLLAMA_BASE_URL` | Local Ollama endpoint | `http://localhost:11434` |
| `FOSS_CHERUB_OPENAI_BASE_URL` | OpenAI-compatible API base URL | `https://api.openai.com/v1` |
| `FOSS_CHERUB_OPENAI_API_KEY` | API key for OpenAI-compatible provider | unset |
| `FOSS_CHERUB_WEB_SEARCH` | External web search fallback (`false` recommended) | `false` |

### Offline Operation

- **Database & FTS5**: Fully offline via local SQLite.
- **Static & AST Analysis**: Fully offline via `tree-sitter` and `semgrep` (with local rules).
- **LLM & Embeddings**: Fully offline when using `ollama` (with locally pulled models) or local `qwen` / `sentence-transformers`. External web search is disabled by default (`FOSS_CHERUB_WEB_SEARCH=false`).

---

## CRAG Implementation Status

| Component | Status | Notes |
| :--- | :--- | :--- |
| AST-aware indexing & FTS5 sync | Implemented | Requires `tree-sitter` grammars for AST extraction |
| 4-path retrieval & RRF fusion | Implemented | Lexical, semantic (requires embeddings), structural, historical |
| Retrieval evaluation & corrective loop | Implemented | Heuristic signals + bounded corrective rounds |
| Context refinement & LLM review | Implemented | Token-budgeted refinement + secret redaction |
| Threshold calibration | Implemented | Reads `retrieval_eval_logs` from SQLite |
| End-to-end retrieval benchmarks | Partial | Fixture suite in `tests/fixtures/`; benchmark quality depends on installed embeddings/LLM |

---

## Development & Testing

```bash
# Run unit & migration tests
pytest

# Run retrieval benchmark baselines (requires dependencies & fixtures)
python -m tests.benchmark.baselines
```

### Repository Layout

```text
FOSS-CHERUB/
├── backend/              # FastAPI server (port 8082)
├── cli/                  # CLI entrypoint (`python -m cli` / `foss-cherub`)
├── crag/                 # CRAG indexing, retrieval, evaluation, refinement, LLM, security
├── db/                   # SQLite adapter & versioned migrations
├── scanner/              # Semgrep + tree-sitter taint + Qwen scanner
├── foss-cherub-ui/       # Next.js 16 + React 19 web dashboard (port 3002)
├── data_processing/      # Research/training scripts (QLoRA fine-tuning, not part of runtime)
├── archive/              # Retired PostgreSQL / NVD / CVE historical scripts
├── tests/                # Unit tests and retrieval benchmark fixtures
├── schema.sql            # Canonical SQLite schema reference
├── pyproject.toml        # Package metadata & optional extras
└── start-all.sh          # Local startup script (backend + frontend)
```

---

## Current Limitations

- **Scanner model requirement**: `backend/api.py` starts cleanly without a local LLM, but `POST /api/scans` / `POST /api/scans/upload` require a local model directory at `FOSS_CHERUB_MODEL_PATH` (`data_processing/merged_model` by default) to run `FOSSCHERUBScanner`.
- **In-memory scan job tracking**: `backend/api.py` currently tracks active scan job status in an in-memory `scans_db` dictionary; scan job status does not survive a backend restart.
- **Optional dependencies**: Full AST extraction and static scanning require `tree-sitter` grammars and `semgrep` installed in the active environment.
- **External provider guard**: `FOSS_CHERUB_ENABLE_EXTERNAL_PROVIDER` is exposed in configuration, but runtime enforcement in `crag/llm/providers.py` is not yet wired.
