# FOSS-CHERUB Architecture Refactor Plan

Implementation plan for all 7 deepening candidates identified in the architecture review (`feat/terminal-native-ai-review`, 2026-12-22). Uses the `codebase-design` vocabulary strictly: **module**, **interface**, **implementation**, **depth**, **deep**, **shallow**, **seam**, **adapter**, **leverage**, **locality**.

## Execution Order

Ordered by dependency so each phase reduces complexity before the next phase deepens a core seam:

1. **Retire dead legacy TUI screens and duplicate `argparse` CLI** (Candidate #5)
2. **Centralize path authorization and repo file containment** (Candidate #4)
3. **Unify provider configuration and model resolution** (Candidate #1 — Top recommendation)
4. **Deepen the static scanner seam and unify finding types / language maps** (Candidate #6)
5. **Consolidate database access, transactions, and pass-throughs behind `CRAGDatabase`** (Candidate #2)
6. **Collapse duplicated review execution and git-diff paths** (Candidate #3)
7. **Collapse duplicated CLI output formatting** (Candidate #7)

---

## Phase 1 — Retire Dead Legacy TUI Screens and Duplicate `argparse` CLI (#5)

- **Delete:**
  - `app/tui/screens/` (`__init__.py`, `home.py`, `review.py`, `findings.py`, `intelligence.py`, `settings.py`) — ~908 lines of unimported placeholder screens.
  - `cli/__main__.py` (and `cli/__init__.py` / `cli/` package) — 346 lines duplicating `app/cli/main.py` with stale config imports.
- **Modify:**
  - `pyproject.toml`: remove `"cli*"` from `[tool.setuptools.packages.find]` and `"cli"` from `[tool.setuptools.package-data]`.
  - `app/cli/main.py`: have `main()` delegate to `app.tui.app:main` instead of duplicating `FossCherubApp().run()`.
  - `tests/test_foundation.py`: import `app.cli.main` instead of `cli.__main__`, and verify the deepened `crag.security` interface.
- **Verification:** `grep` confirms zero remaining references to `tui.screens` or `cli.__main__`; full test suite passes.

---

## Phase 2 — Centralize Path Authorization and Repo File Containment (#4)

- **Modify `crag/security.py`:**
  - Replace import-time `AUTHORIZED_ROOTS` snapshots with dynamic `get_authorized_roots(env=None)` reading `FOSS_CHERUB_AUTHORIZED_ROOTS` (falling back to `os.getcwd()`).
  - Canonicalize authorized roots with `os.path.realpath` and check **all** configured roots in `validate_path()` (fixing the `AUTHORIZED_ROOTS[1]` and symlink mismatch bug).
  - Add `authorize_repo_path(repo_path, *, must_exist=False) -> str` returning the canonical path or raising `ValueError` with a clear diagnostic including authorized roots.
  - Add `resolve_repo_file(repo_root, relative_path, *, max_bytes=1_000_000, must_exist=True) -> Path` enforcing containment via `resolve().is_relative_to(...)`, regular-file check, and size limit.
  - Keep `is_authorized_root` and `validate_path` as thin backward-compatible helpers backed by the new canonical logic.
- **Modify callers to cross one seam:**
  - `app/services/workspace.py` (`__init__` and `source()`)
  - `app/services/correction_service.py` (`_target()`)
  - `app/cli/main.py`, `app/cli/commands/{scan,index,history,calibrate,review}.py`
  - Remove unused security imports in `app/cli/commands/export.py` and `crag/pipeline.py`.
- **Tests:** Add focused in-process unit tests covering multi-root authorization (`roots[1]`), symlinked roots, traversal rejection, and oversized-file rejection.

---

## Phase 3 — Unify Provider Configuration and Model Resolution (#1)

- **New `crag/provider_config.py`:**
  - Move validated nonsecret preference storage, `DEFAULTS`, canonical `ENV` mapping (including `OPENAI_BASE_URL` / `OPENAI_MODEL` / `OPENAI_API_KEY` fallbacks used by `range_review.py`), `load_saved()`, `load()`, `resolve()`, `validate()`, `save()`, `reset()`, and `get_openai_api_key()` into `crag/` so `crag/` never imports upward into `app/`.
  - Keep `app/services/config_service.py` as a tiny re-export module (preserving existing imports cleanly).
- **Modify `crag/llm/providers.py`, `crag/llm/ollama.py`, `crag/llm/openai_compat.py`:**
  - Remove unused `crag.config` imports from `providers.py` and `crag/review.py`.
  - Add `probe()` method to `OllamaChatModel` and `OpenAICompatChatModel` (reusing each adapter's own URL, default model, and auth header logic) and expose `test_chat_connection(provider, config=None) -> bool` in `providers.py`.
  - Respect configured `base_url` in both chat and embedding adapters for `ollama` and `openai-compat`, and read `get_openai_api_key()` consistently in `OpenAICompatChatModel` / `OpenAICompatEmbeddingModel`.
  - Enforce `external_provider_enabled` in **one** place inside `create_chat_model()` / `create_embedding_model()` / `test_chat_connection()`.
- **Modify callers:**
  - `app/services/model_service.py`: read live config once per call instead of 6 separate `ConfigService()` instantiations, drop unused `crag.config` imports, and delegate probing to `crag.llm.providers.test_chat_connection`.
  - `app/services/range_review.py`: route `configured_model()` through `crag.provider_config` and `crag.llm.providers.create_chat_model()` so opt-in gating and env precedence match the rest of the product.
  - `app/cli/commands/config.py`: read live values from `crag.provider_config` and `get_authorized_roots()` instead of frozen `crag.config` constants.
  - `app/cli/commands/models.py`: make `models switch` **persist** validated chat preferences via `ConfigService.save()` instead of discarding an in-memory `ModelService`.
  - `README.md`: document `FOSS_CHERUB_ENABLE_EXTERNAL_PROVIDER=true` alongside the OpenAI-compatible env vars for range review.
- **Tests:** Rewrite `tests/unit/test_model_service.py` to remove `except Exception: pass` and deterministically test env precedence, opt-in gating, adapter probing, and `models switch` persistence.

---

## Phase 4 — Deepen Static Scanner Seam and Unify Finding Types / Language Maps (#6)

- **New `scanner/languages.py`:**
  - Single canonical extension-to-language mapping shared by `scanner/native_python.py`, `scanner/foss_scanner.py`, `crag/indexing/tree_sitter_extractor.py`, and `app/tui/app.py`.
- **Modify `scanner/native_python.py`:**
  - Add typed `NativeFinding` dataclass (`path`, `line`, `cwe`, `message`, `snippet`).
  - Expose public `scan_python_source(path: str | Path, source: str) -> list[NativeFinding]` so callers with in-memory git blobs never import private `_FunctionRules`.
  - Keep `scan_python()` returning the Semgrep-shaped dict format only at the legacy adapter boundary (or convert in `foss_scanner.py`) so existing `FOSSCHERUBScanner` callers keep working identically.
- **Modify `scanner/foss_scanner.py` and `app/services/scan_service.py`:**
  - Ensure `FOSSCHERUBScanner.scan_path()` fast-path (`not self.taint_tracker`) emits a consistent normalized column schema (including `taint_flow`, `retrieval_state`, `retrieval_score`, `evidence_ids`, `llm_conclusion`, `verification_status`).
  - Reuse `scan_python_source()` inside `app/services/range_review.py`, removing the private `_FunctionRules` import and nested dict unpacking.

---

## Phase 5 — Consolidate Database Access, Transactions, and Pass-Throughs Behind `CRAGDatabase` (#2)

- **Modify `db/adapter.py` and `crag/db.py`:**
  - Add `result_payload` support to `DatabaseAdapter.update_review()`.
  - Add `transaction()` / context-manager (`__enter__`/`__exit__`) support to `DatabaseAdapter` so callers close and commit/rollback cleanly.
  - Remove dead line `existing = self.get_default_embedding_model()` in `crag/db.py`.
  - Add explicit domain query methods on `CRAGDatabase` to eliminate raw `_execute` / `_fetchall` / `_fetchone` leaks across:
    - `app/services/review_service.py` (persist `result_payload` atomically inside `update_review` + commit via transaction)
    - `app/services/workspace.py` (`get_workspace_snapshot(repo_id)`, batch finding insertion + transaction)
    - `crag/pipeline.py` (`get_file_anchor_unit(snapshot_id, path)`)
    - `crag/indexing/fts_sync.py`, `crag/indexing/coordinator.py`
    - `crag/retrieval/structural.py`, `crag/retrieval/historical.py`
    - `crag/evaluation/calibration.py`
- **Consolidate shallow wrappers:**
  - Fold `HistoryService` read methods into `ReviewService` (removing the `HistoryService -> ReviewService._row_to_review_result` import cycle), and delete `app/services/history_service.py`.
  - Fold `IndexService` into `IndexingCoordinator` / `CRAGDatabase` transaction handling (owning commit inside `index_repository()`), and delete `app/services/index_service.py`.
  - Ensure all CLI commands (`export.py`, `history.py`, `calibrate.py`, `index.py`, `review.py`) use `with CRAGDatabase() as db:` so zero SQLite connections leak.
- **Tests:** Replace `MagicMock(spec=CRAGDatabase)` in `tests/unit/test_history_service.py` (moved/merged into `tests/unit/test_review_service.py`) and `tests/unit/test_index_service.py` with real temp SQLite assertions, and update `tests/unit/test_workspace.py` / `tests/integration/test_cli_commands.py`.

---

## Phase 6 — Collapse Duplicated Review Execution and Git-Diff Paths (#3)

- **New `crag/git_reader.py`:**
  - Consolidate safe read-only git helpers (`git`, `resolve_commit`, `merge_base`, `read_blob`, `diff_patch`, `diff_name_status`, `changed_lines`, `extract_changed_files`) using `--literal-pathspecs`, `--no-ext-diff`, `--no-textconv`, timeouts, and size limits.
  - Replace the 4 separate git subprocess implementations in `app/services/range_review.py`, `app/services/workspace.py`, `app/cli/commands/review.py`, and `app/tui/app.py` (`load_staged()`).
- **Modify `crag/review.py` and `crag/pipeline.py`:**
  - Add optional `instructions: str = ""` parameter directly to `Reviewer.review()` / `_compose_prompt()`, removing `InstructedReviewer` subclassing in `app/services/workspace.py`.
  - Extract a single shared `_run_review_flow(...)` method inside `CRAGPipeline` used by both `review_diff()` and `review_finding()` (eliminating ~100 duplicated lines of retrieval, deduplication, RRF fusion, reranking, evaluation, corrective loop, refinement, telemetry, and citation formatting).
  - Accept `enable_inference: bool = True` in `CRAGPipeline.review_diff()` / `review_finding()` and wire `app/cli/commands/review.py`'s `--no-llm` flag through so it actually skips inference.
  - Fix `CRAGPipeline.__init__(..., calibrate=True)` so it calibrates with an actual repository ID rather than `repo_path`.
  - Reuse `CRAGDatabase.sha256()` instead of private `extractor._sha256()` in `app/services/range_review.py`.
- **Modify `app/services/workspace.py`, `app/tui/app.py`, and `app/services/export_service.py`:**
  - Route `Task("range")` through `Workspace.run()` with a cancellation checkpoint callback so TUI range reviews respect cancellation mid-run.
  - Handle `RangeReviewResult` explicitly in `app/services/export_service.py` (`to_json()` / `to_sarif()`).

---

## Phase 7 — Collapse Duplicated CLI Output Formatting (#7)

- **New `app/cli/output.py`:**
  - Single CLI output module providing `is_piped()`, `render_json()`, `render_sarif()`, `emit_error()`, and `authorize_or_exit()`.
- **Modify all CLI commands:**
  - Replace copy-pasted `_is_piped()`, `_render_json()`, and `_to_sarif()` in `app/cli/main.py` and `app/cli/commands/{review,scan,index,models,config,history,export,calibrate,findings}.py`.
  - Delegate `review diff` / `review finding` JSON serialization to `app/services/export_service.to_json(result)` so CLI JSON matches `export` with zero drift.

---

## Verification Gate

Run after refactoring all 7 phases:

1. `.venv/bin/python -m tests.benchmark.scanner_accuracy` (expect 7 TP / 0 FP / 0 FN, P/R `1.0`)
2. `.venv/bin/python -m unittest discover -s tests/unit`
3. `.venv/bin/python -m unittest discover -s tests/integration`
4. `.venv/bin/python -m unittest tests.test_migrations tests.test_foundation`
5. Clean isolated `uv tool install --python 3.12 /home/jam/Projects/FOSS-CHERUB` + full Python 3.12 module import walk + full test suite on Python 3.12 + CLI smoke test on a fresh temp git repo
6. `git grep` checks confirming zero remaining imports of deleted modules (`tui.screens`, `cli.__main__`, `history_service`, `index_service`, `_FunctionRules`, `app.services.config_service` inside `crag/`) and zero stray `_execute` leaks outside `db/` and `crag/db.py`.


---

## Architecture verification repairs — 2026-12-23

The approved follow-up plan is implemented on top of the existing refactor.

### Repairs and regression evidence

- Indexing imports `Path`, runs through `Workspace.run(Task("index"), {})`, and owns one transaction covering repository creation, snapshot metadata, code units, symbols, imports, calls, and FTS. Standalone calls commit; calls within a pending transaction use a savepoint and leave the outer commit to the caller.
- HEAD and INDEX identities are captured once. Enumeration and bounded blob reads use those immutable identities, including when HEAD/index changes during indexing. Working-tree reads retain containment, regular-file, and size checks. Their digest covers the bounded file contents actually indexed.
- Every new snapshot includes unchanged files. Repeated indexing preserves earlier evidence across modifications, renames, staged deletions, and missing working-tree files. Snapshot timestamps include microseconds so rapid runs select the latest snapshot correctly.
- Explicit authorization roots reach both authorization checks, including traversal validation. Existing symlink and file-size checks remain in place.
- Saved settings must be a JSON object; every known setting has its declared type. Invalid JSON, unreadable settings, invalid object shapes, and mistyped values produce `ValueError` diagnostics. Range review records incomplete inference and retains scanner findings.
- Chat models are constructed only during enabled inference. Optional Qwen imports are also deferred until use, allowing the core installation's module import walk without torch/transformers. Disabled inference skips query embedding even when stored vectors exist, preventing provider requests in both diff and finding workflows.
- Retrieval allowance resets for every review and is checked before each independent/corrective call. Tests cover limits of two and five calls and pipeline reuse.
- Review persistence uses the database transaction context and restores the result object's persistence metadata after failure. CLI and workspace workflows own the surrounding repository/telemetry commit. Fixtures now commit repository setup explicitly instead of relying on persistence to commit unrelated writes.

`tests/integration/test_architecture_repairs.py` supplies real Git/SQLite regressions, including injected failure on the second file, nested failure with unrelated outer writes, reconnect durability, history pagination, captured-reference mutation, symlink/oversize skips, no-model/no-network workflows, and actual CLI history/JSON/SARIF export. The initial 11 cases failed before implementation (6 failures and 11 errors, including configuration subtests). The stored-vector offline regression was separately observed failing before its fix. Range tests cover malformed settings; a real Textual worker test exercises indexing, offline diff/finding review, reopening history, JSON export, immutable range review, and cancellation after reading a Git blob.

### Commands and environment

Executed with Python 3.14.10 from `.venv/bin/python` and Python 3.12.16 in an isolated uv tool installation. Tool versions: uv 0.13.12, Git 2.56.1, Textual 8.2.8, tree-sitter 0.25.2. Dependency installation used the declared core dependencies; optional local model runtimes were not installed.

```bash
.venv/bin/python -m unittest discover -s tests/unit
.venv/bin/python -m unittest discover -s tests/integration
.venv/bin/python -m unittest tests.test_migrations tests.test_foundation
.venv/bin/python -m tests.benchmark.scanner_accuracy

UV_CACHE_DIR=/tmp/cherub-uv-cache \
UV_TOOL_DIR=/tmp/cherub-tools UV_TOOL_BIN_DIR=/tmp/cherub-bin \
uv tool install --python 3.12 .

# Refresh the isolated wheel after fixes, using the downloaded dependency cache:
UV_CACHE_DIR=/tmp/cherub-uv-cache \
UV_TOOL_DIR=/tmp/cherub-tools UV_TOOL_BIN_DIR=/tmp/cherub-bin \
uv tool install --offline --force --reinstall --python 3.12 .

# Temporary verification drivers created during this repair:
cd /tmp
/tmp/cherub-tools/foss-cherub/bin/python /tmp/cherub-import-walk.py
/tmp/cherub-tools/foss-cherub/bin/python /tmp/cherub-installed-suite.py
/tmp/cherub-tools/foss-cherub/bin/python /tmp/cherub-installed-smoke.py
```

The import driver walks `app`, `crag`, `db`, and `scanner` using `pkgutil.walk_packages` and imports every module. The installed-suite driver asserts those packages resolve under `/tmp/cherub-tools/`, exposes only the source `tests` package for fixtures, discovers unit/integration tests separately, loads foundation/migration tests, and checks the scanner benchmark. This avoids source application imports masking wheel defects. Plain discovery from `tests/` alone discovers only the nine top-level tests, so it is insufficient.

The installed CLI driver invokes `/tmp/cherub-bin/foss-cherub` from a fresh temporary Git repository with a rename, an unsupported JavaScript file, and an oversized file. It verifies indexing skips, immutable range findings despite different working-tree contents, disabled-inference diff/finding review with unusable settings, history across separate processes, and JSON/SARIF export.

The initial restricted install could not resolve PyPI; the authorized network-capable install succeeded. Restricted TUI test processes stalled in asyncio's default-executor shutdown after reporting their first test successful. Running the same tests outside the sandbox completed normally. Final integration and installed-suite runs therefore used the unrestricted execution environment; no production/test code was changed to bypass asyncio shutdown.

### Results

- Python 3.14 source: 41 unit tests, 52 integration tests, 9 migration/foundation tests passed (102 total).
- Python 3.12 installed package, from `/tmp`: **102 tests passed** in 15.465 seconds; scanner benchmark also passed. One initial installed-suite failure exposed a TUI fixture tied to the current directory; the fixture now creates its own README and repository path.
- Scanner benchmark: **7 TP, 0 FP, 0 FN**, precision and recall 1.0.
- Installed import walk: **73 modules imported**.
- Installed CLI smoke: indexing, rename/skipped-file range review, offline diff/finding review, reopened history, JSON and SARIF passed.
- `git diff --check` passed. `rg` checks found no imports of deleted TUI/CLI/history/index modules, no private scanner imports in app/crag, no upward app imports in crag, and no `_execute`/`_fetchall`/`_fetchone` calls outside the database modules.

### Remaining limits

Each new index reparses eligible files to preserve complete evidence; `force_full` remains accepted for compatibility but does not change this behavior. Reusing parsed units for faster indexing is deferred. Working-tree files are read individually, so concurrent edits are not a point-in-time filesystem snapshot; HEAD/INDEX reads are immutable. Working-tree digests exclude skipped/unreadable files.

Live model quality, optional model runtime execution, hosted GitHub workflow execution, and a live PostgreSQL server were not checked. SQLite/Git and core installed CLI/TUI workflows are the verified local/CI scope. Temporary verification drivers/logs live in `/tmp` and are not release artifacts; durable regression coverage is in the repository tests.


### Follow-up live checks

The user subsequently authorized temporary Ollama installation, small-model pulls, a web-sourced example workflow, and sample SQL testing, then selected local sandbox execution only. See [the live validation report](LIVE_VALIDATION.md) for the signed package sources, sandbox assertions, real PostgreSQL results, and failures found/fixed. Both 0.5B and 1.5B models ran, but failed reliability/format checks; scanner findings were retained. PostgreSQL CRUD/transaction checks now pass, while application migrations/FTS remain SQLite-specific. No hosted Actions run was requested after the user's local-only choice.


Final follow-up gate: 46 unit + 55 integration + 9 migration/foundation tests on Python 3.14.10; the installed Python 3.12.16 suite ran all 110 cases with 107 passed and three live opt-ins skipped. Those three checks passed separately in the offline live-service sandbox. The import walk remained 73 modules and the scanner benchmark remained 7 TP / 0 FP / 0 FN. Model review accuracy/format checks failed for both tiny models, as explicitly recorded in the live report; no claim of reliable model adjudication is made.


### Final local beta isolation/trust stage

Implemented the bounded [final beta plan](FINAL_BETA_PLAN.md): frozen repository/snapshot retrieval across all paths, repaired vector projections and fusion, explicit retrieval errors, persisted/exported provenance, historical evidence quarantine, exact saved-snapshot inspection, citation validation, and AI status normalization. CLI/workspace inference is now disabled by default; explicit `--llm`/TUI opt-in retains the existing provider policy.

Final gate: Python 3.14.10 and installed Python 3.12.16 each exercised 131 cases (128 passed, 3 live-service opt-ins skipped). The installed import walk passed all 73 modules; scanner benchmark remained 7 TP / 0 FP / 0 FN; fresh installed CLI history/JSON/SARIF smoke and whitespace checks passed. No model-quality retest, PostgreSQL indexing, hosted run, tag, or publication was performed. This closes the current local beta implementation scope.
