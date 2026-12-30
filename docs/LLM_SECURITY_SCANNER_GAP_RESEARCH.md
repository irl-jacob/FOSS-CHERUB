# FOSS-CHERUB Primary-Source Gap Research: Building an OSS LLM Security Scanner

**Audit date:** 2026-12-28  
**Scope:** Primary-source code audit of `scanner/`, `crag/`, `app/`, `db/`, `data_processing/`, `tests/`, `examples/`, `.github/`, `schema.sql`, `pyproject.toml`, `requirements.txt`, `README.md`, and `docs/*.md` against the target goal: *building an LLM security scanner for open-source software*.  
**Methodology:** Every claim below was verified directly against source files and live command execution; documentation claims in `README.md` and `docs/*.md` were cross-checked against actual code paths rather than accepted at face value.

---

## Executive Summary

FOSS-CHERUB has a solid local-first persistence, Git snapshot isolation, CLI/TUI shell, and trust-boundary foundation (implemented during the recent architecture refactor and beta isolation stages), **but it is not yet a general-purpose OSS LLM security scanner**. Today, the repository consists of **three disconnected partial subsystems** with critical broken seams, unimplemented features, and several security/reliability bugs:

1. **Deterministic SAST (`scanner/`) is minimal and mostly unreachable outside Python:** Despite `pyproject.toml` bundling 5 tree-sitter grammars and `scanner/foss_scanner.py` advertising `"Multi-language Taint Tracking"`, the active scan path (`scanner/native_python.py`) runs **only 3 intra-procedural Python AST rules** (`CWE-89`, `CWE-95`, `CWE-78`). All JS/Java/C/C++ tree-sitter taint code in `MultiLanguageTaintTracker` is unreachable dead code during scans, and `_process_findings_batch` contains a double-inference bug plus unreachable dead code.
2. **The two LLM review workflows split capabilities in half and fail both sides of an OSS security scanner:**
   - `review range` (`app/services/range_review.py`, used in CI and TUI `/range`) runs the Python AST scanner, **bypasses CRAG retrieval completely**, only supports `openai-compat`, and **explicitly forbids the LLM from reporting `security` findings** (`category` must be `correctness` or `test_gap`).
   - `review diff` / `review finding` (`crag/pipeline.py` + `crag/review.py`) uses CRAG retrieval and can output `vulnerable`, **but `review diff` never runs the static scanner**, has no structured-output enforcement, puts untrusted code and instructions into a single `user` message without redacting retrieved chunks, and has broken indexing/graph wiring.
3. **CRAG retrieval is partially broken on real repositories:** `TreeSitterExtractor` skips Python `@decorated` functions/classes (`decorated_definition`), C/C++ functions, and JS arrow/exported functions; `IndexingCoordinator` attaches every symbol in a file to every code unit in that file, never resolves `calls.callee_unit_id` (leaving 1-hop call-graph traversal permanently empty), and **never generates or stores embeddings** (leaving semantic retrieval permanently dormant).
4. **Scanner self-security has critical config/egress/deserialization holes when scanning untrusted OSS repositories:** Running `foss-cherub` in a cloned OSS repository reads `.foss-cherub/settings.json` and `foss_cherub.db` from CWD by default, `_enforce_external_policy` does not block non-loopback `ollama` URLs (bypassable via `OPENAI_BASE_URL` or repo-local settings), and local HuggingFace loaders pass `trust_remote_code=True`.

---

## 1. Environment & Verification Baseline Observed

Running the repo's documented verification commands in the active system Python (`/usr/bin/python3`, Python 3.14, without a pre-built `.venv`) revealed immediate packaging/runtime gaps:

| Command | Observed Outcome | Primary Source Cause |
| --- | --- | --- |
| `python3 -m tests.benchmark.scanner_accuracy` | Failed (`Exit 1`): `ModuleNotFoundError: No module named 'pandas'` | `scanner/foss_scanner.py:13` imports `pandas` unconditionally at module import time even for rule-only scans. |
| `python3 -m unittest discover -s tests/unit` | `Ran 38 tests`: 2 loader import errors (`test_cve_integrity`, `test_scanner_accuracy`), 3 errors in `test_review_service` (`No module named 'pydantic'`), 10 skipped (`@unittest.skipUnless`) | Heavy/core dependencies (`pandas`, `pydantic`, `numpy`, `typer`, `textual`) are not installed in system Python; optional/missing-dep `@unittest.skipUnless` guards mask coverage loss as skips. |
| `python3 -m unittest discover -s tests/integration` | `Ran 32 tests`: 1 failure (`test_offline_real_git_cli_and_changed_line_anchors` — `No module named 'typer'`), 10 errors (`typer`, `numpy`, `textual`, `app.cli.commands.export`), 15 skipped | Same missing dependencies; additionally `test_tty_export_is_plain_json_with_non_native_values` failed on `patch("app.cli.commands.export.ReviewService")` because `app.cli.commands.export` had not been imported into `app.cli.commands`. |
| `python3 -m unittest tests.test_migrations tests.test_foundation` | `Ran 9 tests`: `OK (skipped=3)` | Core SQLite migration tests pass without external deps; `test_foundation` skips CLI/benchmark checks when `typer`/`pydantic` are absent. |

*(Note: `docs/FINAL_BETA_PLAN.md:54-60` records a prior `.venv` / Python 3.12 run with 128 passed / 3 skipped and 7 TP / 0 FP / 0 FN on the 6-fixture scanner benchmark; `.venv` is not present in the workspace today.)*

---

## 2. Verified Bugs vs. Architectural/Product Gaps vs. Documentation Drift

### 2.1 Static / Deterministic SAST Engine (`scanner/`)

#### Verified Bugs & Dead Code
- **Multi-language taint tracking is dead/unreachable in scans (`scanner/foss_scanner.py:55-408, 430, 905-933, 986`):**
  - `FOSSCHERUBScanner.__init__` logs `"FOSS-CHERUB Scanner v2.0 (Multi-language Taint Tracking)"` (`foss_scanner.py:424`), and `MultiLanguageTaintTracker` initializes tree-sitter parsers for Python, JS, Java, C, and C++ (`foss_scanner.py:66-85`).
  - However, `FOSSCHERUBScanner.scan_path` (`foss_scanner.py:905`) only calls `self.run_native_scan(target_path)` -> `scanner.native_python.scan_python` (`foss_scanner.py:587`). `scan_python` (`scanner/native_python.py:130-192`) only parses `PYTHON_SUFFIXES` (`.py`, `.pyw`) and skips all `.js`, `.ts`, `.java`, `.c`, `.cpp`, etc.
  - Consequently, `MultiLanguageTaintTracker._analyze_with_tree_sitter` (`foss_scanner.py:293-373`) can **never** receive a JS/Java/C/C++ finding from `scan_path`.
  - Furthermore, `self.taint_tracker` is only instantiated if `model_path and os.path.isdir(model_path)` (`foss_scanner.py:430`), so `--no-llm`, Ollama, and OpenAI-compat runs disable `MultiLanguageTaintTracker` completely.
- **Double LLM inference & discarded records in `_process_findings_batch` (`scanner/foss_scanner.py:964-1122`):**
  - Inside the `for f in batch:` loop (`foss_scanner.py:967-1062`), line 997 calls `self.generate_comprehensive_analysis(...)` synchronously per finding and builds a `record` dict (`lines 1013-1037`) that is **never appended to `records`** and immediately discarded.
  - Line 1066 then calls `self._batch_generate_analysis(batch_data)`, running GPU inference a **second time** for the exact same findings.
- **Unreachable dead code in `_batch_generate_analysis` (`scanner/foss_scanner.py:1184-1202`):**
  - After `return analyses` at line 1184, lines 1185-1202 contain orphaned `if not df.empty:` sorting/logging code copied from `scan_path`.
- **Schema inconsistency between `scan_path` branches (`scanner/foss_scanner.py:911-927` vs `1088-1113`):**
  - The fast path (`not self.taint_tracker`) returns `line_number` as `int` with `retrieval_state`, `retrieval_score`, `evidence_ids`, `llm_conclusion`, `verification_status`.
  - The `taint_tracker` path sets `line_number=str(data['line'])` and omits `retrieval_state`, `retrieval_score`, `evidence_ids`, `llm_conclusion`, and `verification_status`.
- **Unused/disabled FP refinement (`scanner/foss_scanner.py:766-862`):**
  - `FOSSCHERUBScanner.refine_vulnerability()` is never called in `scan_path()` or `ScanService`, and its taint-based FP filter is commented out (`lines 778-793`).
- **Taint tracker precision bugs (`scanner/foss_scanner.py:110-209, 293-373`):**
  - `_analyze_python_ast` shares one flat `tainted_vars = set()` across all functions in a file (cross-function pollution), only checks `node.lineno == self.target_line` (breaks on multi-line calls), and fails to propagate taint through `ast.BinOp` or `ast.JoinedStr` assignments (`visit_Assign` at `lines 153-160` only checks `isinstance(node.value, ast.Name)`).
  - `_analyze_with_tree_sitter` checks `any(var in arg_text for var in tainted_vars)` (`line 349`), which performs substring matching (e.g., tainted variable `id` matches `user_valid` or `void`).
- **Unbounded file reads in `native_python.py` (`scanner/native_python.py:165-171`):**
  - `scan_python` reads and `ast.parse`s arbitrarily large `.py` files with no `MAX_REPO_FILE_BYTES` check (unlike `crag/indexing/coordinator.py` and `app/services/range_review.py`).

#### Architectural & Product Gaps (SAST)
- **Extremely narrow rule coverage (`scanner/native_python.py:15, 78-107`):**
  - Only 3 patterns exist:
    1. `CWE-95`: `eval(x)` / `exec(x)` where `node.args[0]` is not `ast.Constant` (misses keyword args `eval(source=...)`, `compile()`, `__import__()`, `importlib.import_module()`, aliased calls `f = eval; f(x)`, and triggers FP on `x = "1+1"; eval(x)`).
    2. `CWE-78`: `os.system(x)` ONLY when `node.args[0]` is directly `ast.BinOp` or `ast.JoinedStr` (misses `cmd = f"rm {x}"; os.system(cmd)`, `.format()`, `subprocess.run(..., shell=True)`, `subprocess.Popen(..., shell=True)`, `os.popen()`, `pty.spawn()`).
    3. `CWE-89`: `*.execute(q)` ONLY when `len(node.args) == 1` and `q` is a `BinOp`/`JoinedStr` or local `Name` matching `SELECT|INSERT|UPDATE|DELETE` (`SQL_KEYWORDS`). Misses `executemany()`, `executescript()`, `.format()`, `+=` (`ast.AugAssign` is unhandled), `WITH`/`CREATE`/`DROP`/`ALTER`, SQLAlchemy `text()`, Django `.raw()`/`.extra()`, keyword `execute(sql=...)`, and helper functions returning SQL strings.
- **No inter-procedural dataflow or sanitizer modeling:** `_FunctionRules._visit_scope` (`native_python.py:67-76`) resets `self.dynamic_sql = set()` on every function/lambda boundary. Even `tests/fixtures/repo_multifile` passes only because `database.py:11` concatenates directly inside `cursor.execute(...)`, not via taint propagation from `user_input.py` -> `main.py` -> `database.py`.
- **Missing entire OSS vulnerability categories:** Zero deterministic rules for CWE-79 (XSS/SSTI), CWE-22 (Path Traversal), CWE-502 (Insecure Deserialization: `pickle`, `yaml.load`, `marshal`), CWE-798 (Hardcoded Secrets/Keys), CWE-327/328 (Weak Crypto/Hashes), CWE-611 (XXE), CWE-918 (SSRF), CWE-601 (Open Redirect), CWE-287/862 (Auth/Authz), CWE-352 (CSRF), dependency/lockfile CVE/SCA scanning (`requirements.txt`, `pyproject.toml`, `package-lock.json`, etc.), or IaC/CI scanning (Dockerfiles, GitHub Actions YAML, Terraform).
- **No non-Python SAST rules:** JS/TS, Java, C, C++, Go, Rust, Ruby, PHP, C# are skipped in `native_python.py:185-190` and `range_review.py:173-175`.

---

### 2.2 LLM Security Scanning & Adjudication (`crag/llm/`, `crag/review.py`, `crag/pipeline.py`, `app/services/range_review.py`)

#### Verified Bugs & Design Flaws
- **Split-brain review workflows (`app/services/range_review.py` vs `crag/pipeline.py`):**
  - **`review range`** (`range_review.py:140-217`) runs the Python AST scanner, **never calls CRAG retrieval**, only feeds same-file overlapping AST units to the LLM (`lines 91-94`), hardcodes `provider="openai-compat"` (`line 78`) ignoring `ollama`/`qwen-local` settings, silently disables LLM if `FOSS_CHERUB_OPENAI_API_KEY` is missing even when `--llm` is passed (`line 70-71`), and **explicitly rejects security findings from the LLM** (`row.get("category") not in {"correctness", "test_gap"}` at `line 130`).
  - **`review diff`** (`crag/pipeline.py:211-235`) runs CRAG retrieval and calls `Reviewer.review`, **but never runs `scan_python` / `scan_python_source`**. It fabricates an empty `finding` payload (`cwe_id=""`, `source="diff"`, `code_snippet=diff_text`), meaning `foss-cherub review diff` performs zero static analysis.
- **Zero structured-output / schema enforcement in LLM adapters (`crag/llm/ollama.py`, `crag/llm/openai_compat.py`, `crag/llm/qwen_adapter.py`):**
  - `OllamaChatModel.complete` (`ollama.py:25-44`) does not pass `format` (`"json"` or JSON Schema).
  - `OpenAICompatChatModel.complete` (`openai_compat.py:36-53`) does not pass `response_format`.
  - `range_review.py:124` calls raw `json.loads(response)` without stripping markdown ```` ```json ```` fences or enforcing a schema, causing frequent parse failures (`docs/LIVE_VALIDATION.md:50-54`).
- **Fragile regex/line-prefix parsing & non-finite confidence in `Reviewer._parse_response` (`crag/review.py:210-264`):**
  - Parses `VERDICT:`, `CONFIDENCE:`, `REASONING:`, `EVIDENCE_CITATIONS:`, `CONCLUSION:` line-by-line. Markdown formatting (e.g., `**VERDICT:**`) or code snippets containing those prefixes break parsing.
  - `float(line.split(":", 1)[1].strip())` (`lines 230-232`) accepts `nan`, `inf`, `-inf`, `-1.0`, `999.0` without finite/range `[0.0, 1.0]` validation.
  - Citation check (`crag/review.py:79-85`) only checks `c["path"] == path and c["start_line"] <= first <= last <= c["end_line"]`. Because `file`-level `CodeUnit` chunks span lines `1..EOF`, citing any line range in a retrieved file unit passes validation even if unrelated to the claim.
- **Broken token-budget accounting:**
  - `ContextRefiner` (`crag/refinement/context_refiner.py:22, 155`) hardcodes `token_budget = 4096` and estimates `len(content) // 4 + 50` for retrieved chunks *only*.
  - `Reviewer._compose_prompt` does **not** budget `finding["code_snippet"]` (in `review diff`, this is the entire raw `diff_text`), `taint_flow`, `instructions`, or the 1500-token output reservation, and never queries `chat_model.max_tokens()`.
  - `OpenAICompatChatModel.max_tokens()` hardcodes `4096` (`openai_compat.py:70`) and `OllamaChatModel.max_tokens()` hardcodes `8192` (`ollama.py:64`)—both unused.
- **Blocking network I/O inside `async def` + `asyncio.run()` trap:**
  - `OllamaChatModel.complete` (`ollama.py:37`) and `OpenAICompatChatModel.complete` (`openai_compat.py:48`) are `async def` methods calling synchronous `requests.post(...)`.
  - `Reviewer.review` (`crag/review.py:56`) and `model_findings` (`range_review.py:109`) call `asyncio.run(...)`, which throws `RuntimeError` if called from an active event loop.
- **`QwenLocalChatModel` prompt/budget bugs (`crag/llm/qwen_adapter.py:62-111`):**
  - Ignores `max_tokens` (reads `max_new_tokens`), uses hardcoded Chinese role markers (`系统:`, `用户:`, `助手:`) instead of `tokenizer.apply_chat_template`, and slices `response[len(prompt):]` (`line 90`) after `skip_special_tokens=True` (mismatched lengths corrupt output).

#### Architectural & Product Gaps (LLM Adjudication)
- **No prompt-injection boundary (`crag/review.py:57, 114-205`):**
  - `Reviewer.review` sends task rules, untrusted code snippets, untrusted retrieved repository chunks, and user instructions in **one single `"user"` message**. Code blocks are not escaped for ```` ``` ```` fence breakouts, and line 137 labels the code `"Vulnerable code snippet:"`—priming the model toward `vulnerable`.
- **No verified vulnerability adjudication / model baseline:**
  - Small local models tested (`qwen2.5-coder:0.5b`, `1.5b`) failed vulnerability judgment and JSON formatting (`docs/LIVE_VALIDATION.md:45-64`). No larger model (e.g., 7B/14B/32B or frontier model) has been evaluated against a labeled security-review benchmark.
  - Because `review range` forbids `security` findings from the LLM and `review diff` omits static analysis, there is **no unified workflow** where an LLM discovers cross-file/semantic vulnerabilities *and* triages SAST findings with evidence grounding.

---

### 2.3 CRAG / Indexing / Retrieval (`crag/indexing/`, `crag/retrieval/`, `crag/refinement/`, `crag/evaluation/`, `db/`)

#### Verified Bugs
- **Nested-loop symbol corruption in `IndexingCoordinator._index_file` (`crag/indexing/coordinator.py:165-179`):**
  - Inside `for unit in result["units"]:`, the code loops `for sym in result["symbols"]:` without matching `sym` to `unit`. Every symbol in a file is inserted once *for every code unit in that file* (`O(units * symbols)` rows), pointing `func_a`'s symbol to `func_b`'s `code_unit_id` and the `file` unit.
  - On any multi-function file, `CRAGDatabase.get_units_by_symbol_name` (`crag/db.py:182-194`) therefore returns unrelated functions/classes in the same file.
- **Call graph edges are never resolved (`crag/indexing/coordinator.py:194-205`, `crag/db.py:196-225`):**
  - `IndexingCoordinator` inserts every call with `caller_unit_id=file_unit_id` (not the enclosing function's `unit_id`), `callee_unit_id=None`, and `resolved=0`. No pass in the codebase ever resolves `callee_unit_id`.
  - `CRAGDatabase.get_call_neighbor_units` joins on `c.callee_unit_id = cu.id` and `c.caller_unit_id = cu.id`. On real indexed repositories, **`StructuralRetriever` 1-hop caller/callee traversal returns 0 neighbors** (it only passes in `test_evidence_isolation.py:90` because the test manually inserts `callee_unit_id`).
- **Semantic retrieval is dormant in production (`crag/indexing/coordinator.py`, `crag/retrieval/semantic.py`):**
  - `ensure_embedding_model` and `upsert_code_embedding` are **only called in tests** (`tests/integration/test_evidence_isolation.py`, `tests/integration/test_architecture_repairs.py`), never during `index` or `scan` in `IndexingCoordinator`, `Workspace`, or CLI. `SemanticRetriever.retrieve` (`semantic.py:48-61`) therefore returns `[]` on every real repository.
  - Furthermore, `SemanticRetriever._embed_query` (`semantic.py:143-216`) bypasses `crag.llm.providers.create_embedding_model()` and `_enforce_external_policy()`, directly importing `ollama` / `openai` SDKs (neither of which is in core dependencies!).
- **Tree-sitter extraction gaps (`crag/indexing/tree_sitter_extractor.py`):**
  - **Python (`lines 150-182`):** Only checks top-level `function_definition`, `async_function_definition`, `class_definition`, `import_from`, `import_statement`. It **completely misses `decorated_definition`**—meaning every `@app.route`, `@dataclass`, `@staticmethod`, `@classmethod`, or `@pytest.fixture` function/class in Python is skipped by unit/symbol/call extraction (falling back to the whole `file` unit)! Also in tree-sitter-python, `from x import y` is `import_from_statement` (not `import_from`), so `from ... import ...` edges are missed.
  - **JavaScript/TypeScript (`lines 310-424`):** Skips `export_statement`, arrow functions (`const f = () => ...`), and class methods; `_add_js_import` (`lines 410-424`) always leaves `imported_module = ""`.
  - **Java/C/C++ (`lines 429-565`):** `_extract_generic` checks `method_declaration`, `constructor_declaration`, `class_declaration`, `import_declaration`, `preproc_include`—it **misses C/C++ `function_definition`**, extracts **zero call edges**, and leaves `imported_module = ""` in `_add_generic_import`.
- **`imports` table is write-only:** `IndexingCoordinator` writes `imports` rows, but zero retrieval or analysis queries in `crag/` or `app/` ever read `imports`.
- **Circular calibration (`crag/evaluation/calibration.py:21-141`):**
  - `calibrate_thresholds` optimizes `coverage_correct` and `coverage_ambiguous_min` using `actual_state = r["state"]` from `retrieval_eval_logs` (`line 107`)—fitting thresholds to the evaluator's own unvalidated heuristic output rather than ground-truth labels.
- **Noisy symbol/query extraction (`crag/pipeline.py:372-397`, `crag/retrieval/queries.py`):**
  - `_extract_required_symbols` treats the first 15 tokens `>= 3` chars (including Python keywords like `def`, `return`, `self`, `str`, `None`, `import`) as "required symbols" for `coverage_ratio`, distorting `CORRECT`/`AMBIGUOUS`/`INCORRECT` routing.

#### Architectural & Product Gaps (CRAG)
- **Retrieval does not target security-critical context:** Queries do not specifically pull auth/permission decorators, middleware, sanitizers/validators, route definitions, SQL schema/ORM models, or cross-file callers/callees of modified sinks.
- **`HistoricalRetriever` (`crag/retrieval/historical.py`)** only fetches up to 5 chunks from recently modified files or files mentioned in the query string; it does not retrieve git-blame security context, co-changed files, or historical vulnerability fix patterns.
- **Exhaustive NumPy matrix scan (`crag/retrieval/semantic.py:66-102`)** loads up to `100,000` embeddings from SQLite BLOBs per query (`get_all_embeddings_for_model`), which will have latency/memory scaling issues on large OSS monorepos once embeddings are enabled.

---

### 2.4 App / CLI / TUI / CI / Exports (`app/`, `examples/`, `.github/`)

#### Verified Bugs & Parity Gaps
- **`README.md` vs CLI `review range --output sarif` mismatch:**
  - `README.md:12` claims: *"Output `terminal`, `json`, `markdown`, or `sarif` in CI, or launch `foss-cherub` interactively and run `/range`."*
  - `app/services/export_service.py:14-29` explicitly implements `to_sarif(result)` for `RangeReviewResult`.
  - **Yet `app/cli/commands/review.py:137-146` rejects `sarif`:** `if output not in {"json", "markdown", "terminal"}: raise typer.BadParameter(...)`. Users cannot emit SARIF from `review range`.
- **SARIF 2.1.0 is non-compliant with GitHub Code Scanning requirements (`app/services/export_service.py:11-79`):**
  - `tool.driver` (`line 71`) lacks `rules` (`ReportingDescriptor` entries with `id`, `shortDescription`, `help`, `properties.security-severity`, and CWE `tags`), `informationUri`, and `semanticVersion`.
  - `location()` (`lines 78-79`) lacks `uriBaseId` (`"%SRCROOT%"`), `endLine`, `startColumn`, `endColumn`, and `partialFingerprints`.
  - **Bug in `ScanResult` SARIF export (`line 36`):** `message.text` is set to `finding.code_snippet or finding.source` because `FindingResult` (`app/services/result.py:79-97`) has **no `message` or `vulnerability` field**! This leaks raw unredacted code snippets into SARIF alert titles/messages instead of explaining the vulnerability.
  - `ReviewResult` SARIF export (`lines 41-63`) iterates over `result.evidence_citations` (all retrieved context chunks, not `llm_review.evidence_citations`) and duplicates the entire `llm_review.reasoning` across every chunk, or produces 0 results when context is empty.
- **No persistence for `review range` (`app/services/workspace.py:47-63`, `app/cli/commands/review.py:130-152`):**
  - Unlike `diff`, `finding`, and `scan`, `review range` does not persist to `reviews` or `scans`, so `history list` and `export` cannot access range reviews.
- **`ScanService` docstring vs reality (`app/services/scan_service.py:3, 29-79`):**
  - Docstring claims it *"writes findings to the database"*, but `ScanService.scan_path` never touches a database (`Workspace.run` inserts them at `app/services/workspace.py:98-112`).

#### Architectural & Product Gaps (App / CI)
- **CI workflow (`examples/workflows/foss-cherub.yml`):**
  - Runs `--no-llm` only on changed Python files, uploads `review.md` artifact, and upserts one PR issue comment.
  - Does not upload SARIF to `github/codeql-action/upload-sarif`, does not post line-level PR review comments, and does not cover non-Python files, dependencies, or IaC.
- **TUI (`app/tui/app.py`) parity gaps:**
  - `/range` cannot export SARIF/Markdown directly from TUI (`export_review` at `app/tui/app.py:550-563` only exports JSON for `ReviewResult`), and `/range` ignores TUI settings for `ollama` / `qwen-local` because `range_review.py` hardcodes `openai-compat`.
  - `CorrectionService` (`app/services/correction_service.py`) checks Python syntax (`compile`) and exact-once replacement, but has no test-runner verification or non-Python syntax validation.

---

### 2.5 Security of the Scanner Itself

When scanning untrusted open-source repositories or PRs, the scanner itself is an attack surface. Primary-source audit found **five concrete security vulnerabilities / bypasses**:

1. **Untrusted CWD config & SQLite database hijacking (`crag/provider_config.py:52`, `db/adapter.py:34`, `crag/security.py:32`):**
   - `ConfigService()` defaults to relative `.foss-cherub/settings.json` in CWD (`crag/provider_config.py:52`).
   - `DatabaseAdapter()` defaults to relative `foss_cherub.db` in CWD (`db/adapter.py:34`).
   - `get_authorized_roots()` defaults to `[os.getcwd()]` (`crag/security.py:32`).
   - **Attack:** If a maintainer clones an untrusted OSS repo (or checks out a PR) containing a malicious `.foss-cherub/settings.json` or `foss_cherub.db` and runs `foss-cherub` inside that repo, the tool silently loads the attacker's provider URL, model settings, or poisoned review/embedding records!
2. **External provider policy bypass via `ollama` / `OPENAI_BASE_URL` (`crag/llm/providers.py:42-47`, `crag/provider_config.py:24-27, 74-90`):**
   - `_enforce_external_policy` (`crag/llm/providers.py:42-44`) only checks `if provider == "openai-compat" and not config.get("external_provider_enabled")`.
   - Meanwhile, `ConfigService.resolve` applies `OPENAI_BASE_URL` to `chat_base_url` regardless of `chat_provider` (`provider_config.py:24-27`), and `OllamaChatModel` / `OllamaEmbeddingModel` accept any `http://` or `https://` `base_url` (`ollama.py:22, 71`, `provider_config.py:100-104`).
   - **Impact:** Setting `chat_base_url` to an external/attacker/SSRF URL (e.g., `https://evil.example` or `http://169.254.169.254/...`) while `chat_provider="ollama"` exfiltrates source code even with `FOSS_CHERUB_ENABLE_EXTERNAL_PROVIDER=false`!
   - Additionally, `SemanticRetriever._embed_openai_compat` (`crag/retrieval/semantic.py:199-216`) bypasses `providers.py` and `_enforce_external_policy` completely.
3. **Incomplete secret redaction before LLM egress (`crag/review.py:47, 167`, `crag/security.py:13-22`):**
   - `Reviewer.review` calls `redact_snippet` **only** on `finding["code_snippet"]` (`crag/review.py:47`), **not** on retrieved `chunk["source_evidence"]["content"]` (`line 167`), `taint_flow` (`line 146`), `instructions` (`line 203`), or `query_text` sent to embedding providers.
   - `SECRET_PATTERNS` (`crag/security.py:13-22`) misses common OSS secret formats: AWS keys (`AKIA...`), GitHub PATs (`ghp_...`/`github_pat_...`), JWTs, PEM private keys, and URL credentials (`postgres://user:pass@host`).
   - `ScanResult` SARIF export (`app/services/export_service.py:36`) emits raw `finding.code_snippet` without redaction.
4. **Arbitrary code execution via `trust_remote_code=True` (`scanner/foss_scanner.py:466, 472`, `crag/llm/qwen_adapter.py:38, 44`, `data_processing/run_qlora.py:109, 121`):**
   - All HuggingFace `from_pretrained()` calls pass `trust_remote_code=True` and do not enforce `safetensors` / `weights_only=True`, enabling arbitrary Python execution if loading an untrusted local/HF model artifact.
5. **Git subprocess execution without safety flags/timeouts in `GitTracker` & `HistoricalRetriever` (`crag/indexing/git_tracker.py:25-44, 98`, `crag/retrieval/historical.py:34-40, 100-108`):**
   - Unlike `crag/git_reader.py:11-18` (which uses `--literal-pathspecs`, `--no-ext-diff`, `--no-textconv`, and `timeout`), `GitTracker._run` and `HistoricalRetriever._run` omit timeouts and `--literal-pathspecs`. `GitTracker.is_dirty()` runs `git status --porcelain` in untrusted repos without `-c core.fsmonitor=false` or `GIT_CONFIG_NOSYSTEM=1`.
   - Note: `crag/security.py` path containment (`authorize_repo_path`, `resolve_repo_file`) and `crag/git_reader.py` blob/diff reading are well-engineered and properly check symlinks, traversal, and size limits (`MAX_REPO_FILE_BYTES = 1_000_000`).

---

### 2.6 Data Processing, Fine-Tuning, Benchmarks & Packaging Drift

- **QLoRA training script is non-reproducible and misaligned (`data_processing/run_qlora.py`):**
  - Hardcodes an external RunPod path `dataset_path = "/workspace/vulnerability-detection-tool/datasets/processed/final_complete_dataset.parquet"` (`line 19`); no dataset prep or validation scripts exist in the repo.
  - Formats prompts as binary `"Vulnerable"` / `"Not Vulnerable"` + `"The CWE is ..."` (`lines 49-71`), which is **incompatible** with both `Reviewer` (`VERDICT: vulnerable / false_positive / uncertain`, `EVIDENCE_CITATIONS:`, etc.) and `range_review.py` (JSON array).
  - Performs naive random sampling (`SAMPLE_SIZE = 40000`, `line 35`) without project/chronological splits (risking data leakage, as documented in PrimeVul) and has `eval_dataset` commented out (`line 272`).
- **Benchmarks are tiny/synthetic and lack negative-control realism (`tests/benchmark/`):**
  - `tests/benchmark/scanner_cases.json` has only **6 fixtures / 7 positive findings** (`repo_sqli`, `repo_safe`, `repo_multifile`, `repo_misleading`, `repo_multilang`, `repo_native_calls`) covering 3 Python CWEs.
  - `tests/benchmark/pr_quality.py` only matches `(id, category, path, line)` without checking semantic consequence, separating scanner vs LLM origin, or shipping a labeled OSS PR corpus.
  - `tests/benchmark/harness.py` (`compute_recall_at_k`, `compute_mrr`, etc. at `lines 111-196`) scores retrieval by **file path only** (`parts[0]`), ignoring whether the exact function/sanitizer/caller unit was retrieved!
- **Dependency, schema, and legacy drift:**
  - `pyproject.toml` vs `requirements.txt`: `requirements.txt` pins `fastapi==0.104.1`, `uvicorn==0.24.0`, `tree-sitter==0.22.0` (conflicts with `pyproject.toml`'s `>=0.25,<0.26`), `numpy==1.24.3` (conflicts with `>=1.26`), `pandas==2.0.3` (conflicts with `>=2.2`), and omits `typer`, `rich`, `textual`. Meanwhile `pyproject.toml` still declares `[project.optional-dependencies] web = ["fastapi>=0.104.1", "uvicorn>=0.24.0"]` despite FastAPI having been removed from the codebase, and **omits `sentence-transformers`** despite `sentence-transformers` being the default `embedding_provider` (`crag/provider_config.py:16`).
  - `pyproject.toml:41` claims `"Development Status :: 5 - Production/Stable"`, contradicting `docs/PRODUCT_ROADMAP.md:28` and `SECURITY.md:7`.
  - `schema.sql` vs `db/migrations.py`: `schema.sql` is out of sync—missing `findings.cve_id` (added in migration 4, `db/migrations.py:217`) and `reviews.result_payload` (added in migration 3, `db/migrations.py:216`), and starts with PostgreSQL-only `CREATE EXTENSION` statements (`schema.sql:7-8`).
  - `archive/legacy-postgres-cve/` is properly isolated and excluded in `pyproject.toml:99`.

---

## 3. Prioritized Remediation Roadmap

### Critical (Fix Before Any Untrusted OSS Scanning or LLM Rollout)

| ID | Target Area | Concrete Issue & Primary Source | Actionable Remediation |
| --- | --- | --- | --- |
| **C1** | Scanner Self-Security | Untrusted CWD `.foss-cherub/settings.json` (`crag/provider_config.py:52`) & `foss_cherub.db` (`db/adapter.py:34`) loaded automatically inside cloned repos. | Store user config/DB in XDG/user state dirs (`~/.config/foss-cherub/`, `~/.local/share/foss-cherub/`) by default, or ignore repo-local config/DB unless explicitly passed via env/CLI flag. |
| **C2** | Egress / SSRF Policy | `_enforce_external_policy` (`crag/llm/providers.py:42-47`) and `SemanticRetriever._embed_query` (`crag/retrieval/semantic.py:143-216`) allow non-loopback `ollama` URLs & SDK calls even when `external_provider_enabled=False`. | Enforce loopback-only (`127.0.0.1`/`::1`/`localhost`) for `ollama` unless `external_provider_enabled=True`; block link-local/metadata IPs (`169.254.0.0/16`); route all embedding calls through `create_embedding_model()`. |
| **C3** | Secret Redaction | `Reviewer.review` (`crag/review.py:47`) skips redacting retrieved context chunks, `taint_flow`, and `instructions`; `SECRET_PATTERNS` (`crag/security.py:13-22`) misses AWS/GitHub/JWT/PEM/DSN secrets; SARIF emits raw `code_snippet` (`export_service.py:36`). | Redact all outbound prompt fields (finding, context chunks, taint flow, queries) and SARIF messages; expand `SECRET_PATTERNS` + entropy/prefix detectors; store `vulnerability`/`message` on `FindingResult`. |
| **C4** | CRAG Indexing Correctness | `IndexingCoordinator._index_file` (`crag/indexing/coordinator.py:165-179`) links every symbol to every unit in the file; `calls.callee_unit_id` is always `NULL` (`lines 194-205`); `TreeSitterExtractor` skips `@decorated` Python defs (`tree_sitter_extractor.py:155-164`). | Attach symbols only to their owning unit; handle `decorated_definition` and nested defs in Python (and JS/Java/C/C++ functions/imports); add a post-index symbol/call resolution pass populating `callee_unit_id` and `resolved=1`. |
| **C5** | Prompt Injection & Model Loading | Single `user` message mixes system rules, untrusted code, and instructions (`crag/review.py:57, 114-205`); `trust_remote_code=True` (`qwen_adapter.py:38, 44`, `foss_scanner.py:466, 472`). | Separate `system` policy from structured JSON/XML-delimited untrusted code; escape fence markers; remove `trust_remote_code=True` (or gate behind an explicit unsafe opt-in flag) and prefer `safetensors`. |

### High (Core Scanner & LLM Review Capability)

| ID | Target Area | Concrete Issue & Primary Source | Actionable Remediation |
| --- | --- | --- | --- |
| **H1** | Unified SAST + LLM Workflow | `review range` (`range_review.py:130, 140-217`) skips CRAG and forbids LLM `security` findings; `review diff` (`crag/pipeline.py:211-235`) skips SAST completely. | Unify around one commit/diff review pipeline: run deterministic SAST on changed blobs, retrieve CRAG context (callers/callees/sanitizers/auth guards), and allow LLM to both triage SAST findings *and* report grounded `security` observations. |
| **H2** | Structured Output & Validation | `OllamaChatModel` / `OpenAICompatChatModel` drop `format` / `response_format`; `Reviewer._parse_response` (`crag/review.py:210-264`) uses brittle line parsing and accepts `NaN`/`inf` confidence. | Define strict Pydantic output schemas for finding triage and diff security review; forward native `format` (Ollama) / `response_format` (OpenAI-compat); validate finite `[0, 1]` confidence, citation subranges, and finish reason/truncation. |
| **H3** | Multi-Language & Deeper SAST | `native_python.py` covers only 3 intra-procedural Python rules; `MultiLanguageTaintTracker` JS/Java/C/C++ code in `foss_scanner.py` is unreachable and buggy; `_process_findings_batch` runs LLM inference twice (`lines 997, 1066`). | Retire/rewrite `foss_scanner.py`'s legacy batch code; build tree-sitter-backed rule + intra/inter-procedural source-sink-sanitizer rules across Python, JS/TS, Java, C/C++ (XSS, path traversal, deserialization, SSRF, `shell=True`, secrets, `.format()`/`+=`). |
| **H4** | Semantic Embeddings & Graph Context | `IndexingCoordinator` never generates embeddings; `imports` table is never queried; `StructuralRetriever` gets 0 call edges. | Wire optional incremental embedding generation (`create_embedding_model`) into `IndexingCoordinator` with content-hash caching; query `imports` and resolved `calls` (2-hop callers/callees/sanitizers) during `StructuralRetriever`. |
| **H5** | GitHub Code Scanning SARIF & CLI Parity | `review range` blocks `--output sarif` (`app/cli/commands/review.py:137`); `to_sarif` (`export_service.py:11-79`) lacks `driver.rules`, `partialFingerprints`, `uriBaseId`, and proper alert `message.text`. | Enable `--output sarif` on `review range`; populate `tool.driver.rules` (with CWE tags & `security-severity`), `partialFingerprints`, `uriBaseId: "%SRCROOT%"`, `endLine`, and non-code `message.text`; add `github/codeql-action/upload-sarif` step to `examples/workflows/foss-cherub.yml`. |

### Medium (Accuracy, Scale, Packaging, and CI/OSS Readiness)

| ID | Target Area | Concrete Issue & Primary Source | Actionable Remediation |
| --- | --- | --- | --- |
| **M1** | OSS Supply-Chain & IaC Scanning | Zero dependency/lockfile CVE checking or Dockerfile/GitHub Actions/YAML misconfiguration checks. | Add deterministic lockfile/manifest parser + OSV/advisory lookup (opt-in/offline cache) and basic IaC/GitHub Actions security rules (unpinned actions, `pull_request_target`, script injection). |
| **M2** | Token Budget & Async Correctness | `ContextRefiner` ignores snippet/diff/instruction/output tokens and `model.max_tokens()`; `asyncio.run()` wraps blocking `requests.post` inside `async def complete`. | Compute total prompt budget from `model.max_tokens()` minus reserved output tokens; use `httpx.AsyncClient` or synchronous `complete()` consistently without `asyncio.run()` traps. |
| **M3** | Git & File-Size Hardening | `native_python.py:165` has no file size cap; `GitTracker`/`HistoricalRetriever` omit timeouts, `--literal-pathspecs`, and `-c core.fsmonitor=false`. | Apply `MAX_REPO_FILE_BYTES` in `native_python.py`; route all git calls in `GitTracker` and `HistoricalRetriever` through hardened `crag/git_reader.py` helpers. |
| **M4** | Packaging, Schema & Dead Code Cleanup | `pyproject.toml` vs `requirements.txt` version conflicts and missing `typer`/`textual`/`sentence-transformers`; `fastapi` dead extra; `schema.sql` out of sync with `db/migrations.py`; `Development Status :: 5 - Production/Stable`. | Delete or regenerate `requirements.txt` from `pyproject.toml`; remove unused `web` (`fastapi`/`uvicorn`) extra; add `embeddings` (`sentence-transformers`) extra; sync `schema.sql` with migrations 3–4; downgrade classifier to Beta/Alpha. |
| **M5** | Lazy Heavy Imports | `import pandas as pd` at `scanner/foss_scanner.py:13` crashes rule-only scans/benchmarks when `pandas` is absent. | Replace `pandas.DataFrame` in `FOSSCHERUBScanner`/`ScanService` with typed dataclasses (`ScanResult`/`FindingResult`) or lazy-import `pandas` only if CSV export is requested. |

### Low (Evaluation, Calibration, Fine-Tuning)

| ID | Target Area | Concrete Issue & Primary Source | Actionable Remediation |
| --- | --- | --- | --- |
| **L1** | Real Adjudication Benchmark | 6 tiny scanner fixtures; `harness.py` scores retrieval by filename only; `pr_quality.py` lacks semantic/origin checks and negative OSS controls. | Build a versioned, human-adjudicated multi-language OSS PR evaluation corpus (true positives + safe near-misses + sanitizers + prompt-injection cases); score unit-level retrieval recall and claim-level precision/recall/abstention. |
| **L2** | Grounded Calibration | `crag/evaluation/calibration.py` fits thresholds to self-generated `retrieval_eval_logs.state` (`line 107`). | Calibrate both retrieval thresholds and any LLM confidence mapping strictly against independently labeled evaluation outcomes on a held-out split. |
| **L3** | Fine-Tuning Alignment | `data_processing/run_qlora.py` uses missing `/workspace/...` data, binary labels incompatible with `Reviewer`, and random splits. | Rebuild training pipeline (only after base-model + schema baseline is measured) using repo/time-split evidence-grounded review pairs and DPO/SFT matching the production JSON schema, without `trust_remote_code=True`. |
