# Architecture research: inference quality and storage boundaries

Follow-up: the evidence isolation/fusion/provenance and unverified-AI repairs described here were subsequently implemented and tested in the [final local beta stage](FINAL_BETA_PLAN.md). Schema-controlled generation and full PostgreSQL indexing remain deferred. The findings below record the pre-repair research state.

This is a source-backed recommendation, not a new live-service test. Local observations below come from [LIVE_VALIDATION.md](LIVE_VALIDATION.md) and inspection of the named source files. Upstream documentation establishes available capabilities; it does not establish that this application has implemented or validated them.

## Recommendation

Keep one local-first application with the existing CLI/TUI, application services, scanner/retrieval code, provider adapters, and database layer. Keep SQLite as the supported default. Repair repository/snapshot provenance, tighten the inference contract, and make database capability boundaries explicit before considering a larger redesign. The reported failures do not justify microservices, multiple cooperating model agents, or a mandatory database server.

Two different failures need different repairs: unreliable vulnerability judgment needs evaluation and evidence checks; SQLite-specific indexing needs a real PostgreSQL implementation only if the product needs one. A database change cannot make a model's security conclusions correct.

## What the live run actually established

The recorded run loaded `qwen2.5-coder:0.5b` and `:1.5b`, exercised native Ollama and local OpenAI-compatible generation, completed CLI workflows, and persisted results. These are connectivity and integration successes. They are distinct from model quality:

| Observed result | Consequence |
| --- | --- |
| The 0.5B model contradicted itself, invented an `app.py:42` citation, and produced invalid range-review JSON. | Neither its evidence references nor its verdicts can be trusted without validation. |
| The 1.5B model labeled unsafe SQL concatenation `false_positive` at confidence 1.0, lacked usable finding reasoning, and produced invalid range-review JSON. | A syntactically valid, confident answer can still be wrong. |
| Scanner findings survived invalid model output. | Preserve this separation as a product invariant. |
| PostgreSQL repository CRUD, durability, and transaction/savepoint checks passed against a prepared compatible schema. | This is limited adapter coverage, not end-to-end indexing support. |

The run also found and repaired request option placement, missing output limits, invalid-verdict handling, and SQL placeholder compatibility. These concrete defects contributed to earlier failures. Their repair did not make either tiny model pass the quality check. The record does not isolate a single cause for every malformed answer, nor prove that model size alone caused them.

## First repair: evidence provenance

Code inspection and the accompanying local probes identified defects in the evidence path that should precede further model selection:

- `LexicalRetriever.retrieve` receives `repository_id` but does not pass it into `fts_search`; the SQL only filters by the FTS query. A synthetic two-repository in-memory probe returned a foreign repository's row when requesting the first repository. Snapshot filtering is also absent from this search path.
- Inspection of the saved 0.5B diff-review context found two repository IDs in the reused test database. Those repositories contained identical synthetic content, so this is evidence of contamination, not proof that it caused the bad verdict.
- Semantic retrieval requests embeddings without repository/snapshot scope. `DatabaseAdapter.get_embeddings_by_model` also omits fields required to reconstruct candidates. A synthetic vector-retrieval probe raised `KeyError('repository_id')`; the pipeline catches retrieval exceptions and can continue with a degraded candidate set.
- `fuse_candidates` reuses a source candidate object, clears its lexical score and match reasons, then reads those already-cleared fields while merging. A synthetic lexical-only probe changed a score of approximately `0.999999` and `['fts5:isolationprobe']` to `0` and `[]`. Refinement excludes candidates lacking match reasons, so usable lexical evidence can disappear before inference.
- Context refinement drops snapshot identity, and `ReviewService` reconstructs context units with an empty `snapshot_id`. This weakens the ability to establish which revision actually supplied an answer's evidence.

The implementation sites are [lexical retrieval](../crag/retrieval/lexical.py), [FTS SQL](../crag/db.py), [semantic retrieval](../crag/retrieval/semantic.py), [database projections](../db/adapter.py), [fusion](../crag/retrieval/fusion.py), [refinement](../crag/refinement/context_refiner.py), [pipeline error handling](../crag/pipeline.py), and [review persistence](../app/services/review_service.py).

Carry repository and snapshot identity from indexing through every retrieval path, refined context, persisted review, and export. Enforce scope in queries before limiting/ranking, preserve source evidence during fusion, and make retrieval failures visible in the result rather than silently indistinguishable from no matches. Focused regression checks should place the same filename/symbol in two repositories and two snapshots and prove that only the requested evidence is returned; another should prove lexical-only evidence survives fusion/refinement. These are repairs within the existing modules, not a reason to create a new service. The semantic probe stopped on the missing-field error; it did not empirically demonstrate a foreign semantic candidate.

## Inference: enforce structure, then evaluate meaning

Code inspection finds that `crag/llm/ollama.py` builds a request without a `format` field and `crag/llm/openai_compat.py` does not forward `response_format`. Both adapters whitelist generation options. Asking for JSON in a prompt therefore does not currently invoke the providers' schema constraints.

Ollama documents native `format: "json"` and JSON Schema supplied through `format`; its examples also validate the returned data. Its OpenAI-compatible API exposes structured output through `response_format`. JSON mode and an explicit schema are separate choices: valid JSON alone does not constrain required fields or verdict values. [Ollama structured outputs](https://docs.ollama.com/capabilities/structured-outputs), [Ollama OpenAI compatibility](https://docs.ollama.com/api/openai-compatibility).

The smallest proposed improvement is a shared application response schema, passed through the existing provider seam with provider-specific request fields. Reuse installed Pydantic for response validation. Keep bounded output and handle unsupported schema controls, HTTP failures, truncation, missing fields, and invalid responses explicitly. Do not silently retry an unsupported schema request as unconstrained text and report it as equivalent success. This proposal has not been tested against the recorded model artifacts.

Schema conformity addresses representation. It cannot establish that SQL concatenation is safe, that a citation exists, or that confidence 1.0 is calibrated. Validate evidence IDs, paths, and line ranges against the supplied snapshot/context; keep generated findings and judgments unverified until independently checked. Invalid output should produce an explicit incomplete/uncertain state while deterministic findings remain available. Model output should not silently suppress scanner findings or become a security gate.

The current prompt itself supplies `app.py:42` as an example citation; the tiny model repeating that reference is therefore not evidence that it independently discovered such a location. The parser accepts `is_supported_by_evidence` as a model assertion rather than an independently established fact. Remove misleading concrete example citations and validate actual references. Context budgeting also needs to include instructions/schema and the reserved output allowance, not only a characters-divided-by-four estimate of code content. The recorded local Ollama configuration exposed a 4,096-token context while the adapter advertises 8,192; the effective runtime limit must govern packing. These are plausible contributors to reliability problems, not an experimentally isolated explanation of every observed answer.

The Qwen team's release describes six sizes from 0.5B to 32B, with Base and Instruct variants, and reports coding benchmark results for the family. Its headline generation/repair comparisons prominently concern 32B; those claims cannot be transferred to the downloaded tiny models or to vulnerability adjudication. The upstream benchmarks are reasons to evaluate candidates, not evidence that an untested 7B/14B/32B model passes this application's task. [Qwen2.5-Coder family release](https://qwenlm.github.io/blog/qwen2.5-coder-family/).

Evaluate any candidate with the exact model identity, quantization, prompt/schema, context budget, and runtime settings recorded. Separate format success, evidence validity, unsafe-code recall, safe-code false positives, abstention, latency, and memory use. Include safe parameterized SQL alongside unsafe concatenation, misleading comments, missing context, and multi-file cases. No replacement model was downloaded or evaluated for this document.

## Storage: PostgreSQL is capable; the application's search path is SQLite-specific

`db/migrations.py` uses SQLite connection APIs, PRAGMAs, SQLite schema inspection, FTS5 virtual tables, and SQLite trigger syntax. `crag/db.py::fts_search` uses `MATCH`, FTS rowids, and `bm25(code_fts)`. `crag/retrieval/lexical.py` constructs an FTS5 query string and interprets its rank. `db/adapter.py::_lastrowid` returns `None` on PostgreSQL. These are implementation boundaries beyond translating parameter placeholders.

SQLite FTS5 is a virtual-table search implementation with its own query syntax, external-content maintenance, and BM25 scoring. Its better matches have numerically lower BM25 values. [SQLite FTS5 documentation](https://www.sqlite.org/fts5.html).

PostgreSQL has native full-text search: document processing creates `tsvector`, query processing creates `tsquery`, and `ts_rank`/`ts_rank_cd` rank matches. Parser and dictionary configuration affect tokenization, including identifiers. Its ranking functions differ from FTS5 BM25, so existing score transformations or thresholds require evaluation. GIN is the preferred PostgreSQL text-search index type. [PostgreSQL 18 text-search controls](https://www.postgresql.org/docs/18/textsearch-controls.html), [PostgreSQL text-search indexes](https://www.postgresql.org/docs/current/textsearch-indexes.html).

Keep the SQLite path for the current local product. Pursue PostgreSQL when an actual requirement such as shared server persistence, concurrent writers, or centralized operations warrants its deployment and maintenance cost. If that requirement arrives, implement a complete backend boundary for schema/migrations, generated IDs, transactions, indexing maintenance, lexical query construction, and ranked retrieval. Preserve repository/snapshot scope and deterministic ordering in the retrieval contract; do not pass an FTS5 query string into PostgreSQL unchanged.

SQLAlchemy Core is an option if dual-backend SQL maintenance becomes substantial, not a prerequisite for the current fix. It is not presently a project dependency. Its dialects handle different SQL and identifier-return behavior, but do not automatically translate arbitrary FTS5 DDL or search semantics. Its PostgreSQL dialect uses `INSERT ... RETURNING` to retrieve generated primary keys; its SQLite dialect also supports `RETURNING` while retaining `cursor.lastrowid` for simple inserts. A small backend-specific `RETURNING id` implementation may be enough before any ORM migration. [SQLAlchemy PostgreSQL dialect](https://docs.sqlalchemy.org/en/20/dialects/postgresql.html#insert-update-returning), [SQLAlchemy SQLite dialect](https://docs.sqlalchemy.org/en/20/dialects/sqlite.html#insert-update-delete-returning).

## Work sequence and evidence still needed

1. Repair repository/snapshot scope, candidate field completeness, fusion evidence loss, and persisted evidence provenance. Add isolation/fusion regression checks and visible retrieval-failure diagnostics.
2. Keep SQLite support and the scanner/model separation explicit in user-facing claims. An explicit unsupported backend should fail clearly instead of appearing to provide a complete indexing service.
3. Add schema transport, complete context budgeting, and response/evidence validation through the current provider adapters and review workflows, with focused contract tests and a real provider check.
4. Expand the adjudication evaluation before selecting or approving any model. Seven scanner true positives with zero observed false positives/negatives in the recorded fixtures are a useful regression result, not broad scanner accuracy or recall evidence.
5. Implement PostgreSQL search only after its product requirement is accepted. Acceptance must include fresh schema creation, upgrade/data preservation, generated IDs, real indexing/reindexing, search relevance and repository/snapshot isolation, rollback, and CLI/TUI history/export behavior.

The user chose local sandbox execution; hosted GitHub Actions was deliberately skipped. The local official-workflow script run and actionlint do not prove hosted runner/service-container behavior. Existing unit/integration/live results remain those recorded in [LIVE_VALIDATION.md](LIVE_VALIDATION.md). The accompanying synthetic retrieval probes described above add focused defect reproductions, not new model-quality or performance measurements.

Skipped: product code changes, additional model inference, and hosted Actions execution. Risk: structured output improves response shape; it does not make an unvalidated model a reliable security reviewer.
