# Blood migration assessment

Date: 2026-12-30. Decision: **do not rewrite FOSS-CHERUB to finish this project.** Finish the Python release and use Blood for a separate learning project. If a complete migration becomes an explicit learning goal, use the staged plan below. This document plans that migration; it does not implement it.

## Setup verified

Blood was already installed outside this shell's PATH. The installed binary reports `blood 0.0.28 (#de7e0ab5, store vintage #b6a0044a)`. GitHub's latest-release API also returned v0.0.28 during this assessment. No reinstall was necessary.

```sh
export PATH="$HOME/.blood/bin:$PATH"
blood --version
```

Add the export to your shell profile if you want it in future terminals. The profile was not modified. The installed skill at `/home/jam/.agents/skills/blood/SKILL.md` resolves to `/home/jam/.blood/toolchains/v0.0.28/share/skill`; it was read along with its package reference and the upstream skill.

A disposable generated package in `/tmp/cherub-blood-migration-smoke` passed `blood check`, `blood test` (one test), `blood lint` (zero findings), `blood build`, and native execution. It printed `hello from cherub_probe`. Offline package searches located SQLite, Tree-sitter and TUI packages; a standard-library signature lookup succeeded. This verifies basic compiler operation, not application compatibility.

The compiler warned that installed **Clang 23.1.5 has a known loop-vectorization miscompile at -O2/-O3**, recommending Clang 23.1.8+ or another Clang 16+ driver via `BLOOD_CC`. Resolve that warning before optimized release validation. No system compiler was changed. A Tree-sitter dependency preview attempted network access and failed under restricted DNS; no external Blood package was built or tested here.

## Is it wise?

For the stated goal of finishing a resume project, no. The current application already spans deterministic scanning, committed Git snapshots, retrieval, persistence, multiple AI protocols, credentials, two terminal interfaces, correction previews, exports and containers. Rewriting those components would create another development cycle and require fresh evidence that existing protections still hold.

Blood offers native compilation, explicit service dependencies, and built-in testing tools. Its maintainers also describe it as early pre-alpha, with breaking changes before 1.0 and known ownership-checker gaps. Performance claims in its repository are not measurements of FOSS-CHERUB. A language change cannot establish AI factual accuracy. [Upstream project](https://github.com/anomalyco/blood)

The current working tree has evolved since the earlier AI research: structured provider responses, an advisory lookup service, a verification service, additional scanner rules and a range TUI now exist. Preserve and test that current implementation; do not plan from the older report's list of missing features. AI evidence checks still do not make semantic conclusions proven.

## Proposed destination and dependency mapping

Use one Blood application with modules matching existing responsibilities. Keep Git and model inference as external services/tools. “Complete migration” means no Python application runtime; it does not require rewriting Git, an inference engine, or SQLite in Blood. A temporary Python bridge is a transition, not completion.

| Current responsibility | Proposed Blood implementation | Gate before replacement |
| --- | --- | --- |
| Typer CLI, result dataclasses/Pydantic, JSON/Markdown/SARIF | `cli.Command`, typed records, `std.json`; port export formatting | Same commands, flags, result fields, fingerprints, exit codes and error behavior |
| Python AST rules; JS/Java/C/C++ Tree-sitter rules; secret/workflow rules | Port rules using vetted grammars and Blood Tree-sitter or C bindings; reuse regex package where semantics match | Compare actual findings, scopes, malformed-source handling and byte/line positions; a syntax highlighter is insufficient |
| GitPython and Git subprocesses | Initially keep system Git with argument arrays and bounded output | Merge-base, immutable blobs, renames/deletions, unusual filenames, timeouts and no execution of repository content |
| SQLite database, migrations, FTS5/BM25 and history | Prefer existing SQLite engine through a small C binding unless Blood's engine passes all compatibility checks | Transactions, rollback, backup, triggers, FTS queries/ranking, WAL and snapshot isolation on copied databases |
| Tree-sitter indexing and CRAG retrieval | Typed code units/symbols, lexical/structural/history queries, vector arithmetic and existing fusion logic | Repo/snapshot scoping, historical provenance, deterministic ranking, cancellation, incomplete coverage and budget limits |
| HTTP providers and embeddings | Blood HTTP client; preserve each provider's request/response contract; external Ollama for local inference | Consent/endpoint policy, redirect checks, redaction, schema forwarding, refusal/truncation/timeouts and finite-number validation |
| In-process Transformers/PyTorch Qwen adapter | External inference service or explicitly retained compatibility worker | Removing the Python runtime requires replacing this mode; do not silently drop it and call the port complete |
| Config and secrets | Preserve env/session/keyring/opt-in file semantics using OS integration | Never move keys into repository config; permissions, masking, deletion and error messages must remain safe |
| AI verification and advisory lookup | Port validation, offline glossary and opt-in cached network lookup | Unverified labels persist; scanner findings survive model failure; examples do not become claims about user code |
| Textual dashboard/range UI/menu | Reimplement in `tui`/`terminal`; reuse service layer | Keyboard/focus, resize, background task cancellation, setup, all four range views, overwrite confirmations and headless tests |
| Correction preview/apply/undo | Port file identity checks, unique-match edits and validation | Stale source, partial-write failures, backup/undo and explicit user application retain protections |
| Docker, scripts, workflows, packaging | Build and package native executable plus required assets/runtime dependencies | Fresh Linux install/container, read-only scans, non-root operation, exit codes and artifact compatibility |

The package catalog confirms candidates, not drop-in equivalence. Blood's TUI has a different state/update/render API from Textual and provides a headless test harness. [TUI documentation](https://raw.githubusercontent.com/anomalyco/blood/v0.0.28/pkg/tui/README.md)

`bsqlite` documents some FTS5 support, so it would be incorrect to claim FTS5 is absent. It also documents SQL, schema, locking and platform limitations. Our migrations and `bm25(code_fts)` queries need executable compatibility tests. Do not open the real user database for experimental writes or assume SQLite file compatibility implies equivalent behavior. [Database documentation](https://raw.githubusercontent.com/anomalyco/blood/v0.0.28/pkg/bsqlite/README.md)

For remote HTTPS, use the documented AWS-LC-backed transport rather than Blood's unaudited native TLS implementation; the Blood wrappers themselves are new. Local-only plaintext transport must reject remote destinations. Do not implement cryptography as part of this port. [Transport options](https://github.com/anomalyco/blood#cryptography-and-tls)

## Staged migration if deliberately chosen

1. **Freeze the Python reference.** Preserve the dirty working tree, inventory commands and supported modes, and record fresh baseline test results. Create scrubbed fixtures for scanner results, Git ranges, exports, settings and copied database history. Keep generated IDs/timestamps normalized only where irrelevant to behavior. Do not treat known bugs as desired compatibility.
2. **Resolve feasibility first.** Pin Blood and dependencies, fix the compiler warning, and run small isolated probes for actual SQL/FTS migrations, parser grammars, provider error handling, OS credentials and TUI cancellation. Each probe must use the real required behavior. Stop if it requires maintaining a compiler fork or substantial replacement infrastructure.
3. **Port one vertical slice.** A separate `cherub-blood` executable reads a committed range, scans one supported language and emits JSON/SARIF. Differentially compare it with Python on positive cases, controls and failure cases. Keep the normal entry point on Python.
4. **Complete offline core.** Port remaining rules, indexing, retrieval, histories, exports and correction operations. Use disposable databases until crash/rollback and cross-repository/snapshot tests pass. Preserve existing schema when feasible; otherwise use an explicit versioned import with backups and counts, never a silent destructive conversion.
5. **Port optional AI and enrichment.** Use mock protocol tests before live model calls. Preserve current consent, secret handling and all unverified labels. Keep model evaluation separate from implementation parity. Declare how in-process Qwen is replaced; externally served models remain external dependencies.
6. **Port the interfaces.** Build the dashboard, range views, menu and settings over the validated services. Test terminal interactions and cancellation; redesigning screens is extra scope. Port workflow generation, container launch and packaged assets.
7. **Cut over only on evidence.** Run the complete contract corpus through both implementations, review intentional differences, test clean installation and rollback, then change default entry points. Keep the previous Python release available. Remove Python only after every supported mode has a documented replacement or an explicitly accepted removal.

Every Blood stage ends with `check`, `test`, `lint` and a native build. Existing Python tests remain useful as an external oracle; translated tests alone can repeat a translation mistake. Database and evidence-isolation failures block migration. Performance is measured on representative repositories and hardware, including cold/warm indexing and memory, rather than inferred from language choice.

## Recommended stopping point

Keep FOSS-CHERUB in Python, complete its release checks and documentation, and demonstrate its honest limitations. If learning Blood is appealing, time-box a separate small offline report viewer or exporter, using scrubbed existing JSON. That provides language experience without reopening scanner correctness and persistence. Only revisit the full plan if the rewrite itself becomes the desired project.

No application migration, database conversion, model calls, hosted workflow run, or Python regression rerun occurred in this assessment. The toolchain smoke test does not establish production readiness. Primary references: [release v0.0.28](https://github.com/anomalyco/blood/releases/tag/v0.0.28), [upstream skill](https://github.com/anomalyco/blood/blob/v0.0.28/skills/blood/SKILL.md).
