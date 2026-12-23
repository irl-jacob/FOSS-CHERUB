# Final beta implementation plan

Scope: close evidence-isolation and AI-verification gaps within the existing local application. Preserve the current working tree and public review workflows. Do not add PostgreSQL indexing, new models, hosted workflows, or a framework rewrite.

1. Freeze one repository/snapshot scope per review. Apply it to lexical, semantic, structural, historical, anchor, and corrective retrieval before ranking/limits. Reject mismatched evidence at the pipeline boundary and report degraded retrieval explicitly.
2. Preserve evidence scores, reasons, repository/snapshot identity, and distinct source locations through fusion, refinement, persistence, history, and JSON/SARIF export. Repair the vector database projection.
3. Validate model citations against the supplied evidence. Disable inference by default in CLI/workspace; require an explicit CLI flag or TUI switch. Treat model support/confidence as advisory: all AI output remains explicitly unverified in stored results and CLI/TUI/exports, including reopened historical reviews. Preserve scanner findings.
4. Add real SQLite/Git regression cases for foreign repositories, old snapshots, mid-review snapshot changes, failed/rogue retrievers, lexical-only fusion, vectors, citations, persistence, and exports. Verify normal and inference-disabled workflows.
5. Run the full unit/integration/migration/foundation suite, scanner benchmark, installed Python 3.12 checks, and document results and the finite beta stopping point. Do not publish or tag automatically.

Done means these invariants hold: no foreign repository/snapshot context reaches the model; one review uses one captured snapshot; genuine retrieval errors are visible; evidence survives reconnect/export; model assertions cannot become independently verified findings.

## Implemented boundary

- Pipeline reviews capture one snapshot before anchors/retrieval. Standalone retrievers retain their existing default of resolving the repository's latest snapshot, and validate an explicitly supplied snapshot. Missing snapshots remain an empty scope for the entire review.
- Database lexical/vector/symbol/call queries filter repository and snapshot before returning bounded results. Vector rows now carry the full code-unit identity. Cross-snapshot/cross-repository call targets are excluded.
- Independent and corrective retrieval validate returned candidates before fusion. Invalid scopes and exceptions produce typed, source-free diagnostics in `evaluation.retrieval_errors`; other valid paths can continue. A final context check fails before the model if refinement changes scope.
- Fusion copies input candidates and retains path scores/reasons. Refinement deduplicates repeated source locations, preserving distinct locations with identical text. Snapshot/language/file/content identity survives the service mapping and JSON export; SARIF retains the captured snapshot and an unverified origin label.
- The model's support flag is never independent verification. New and reopened AI results are normalized to `verification_status: unverified` and `is_supported_by_evidence: false`. Citation paths/ranges must be present in supplied context. The misleading example citation was removed from the prompt.
- Historical payloads with foreign/missing/mixed evidence scope are filtered on read with an explicit `history: UnverifiableEvidence` diagnostic. Stored historical rows are not deleted or overwritten by this read.
- Saved review inspection always displays stored evidence, even when the current file exists or two selected snapshots share the same path. Working-tree inspection remains available for scanner findings/correction.
- CLI/workspace inference defaults off. `--llm` or the TUI Experimental AI switch enables it; `--no-llm` remains compatible. Provider credential/external-provider opt-in rules are unchanged. Low-level review API defaults remain compatible for existing callers.

## Regression coverage

`tests/integration/test_evidence_isolation.py` uses real SQLite data with two repositories and multiple snapshots. It checks all four retrieval paths, vector metadata, cross-scope call edges, fusion input preservation, distinct identical-content locations, snapshot changes during diff/finding review, initially absent snapshots, hostile retrievers/refiners, source-free error reporting, invalid citations, legacy quarantine, reconnect persistence, and JSON/SARIF trust labels. The initial 12 cases failed before the fixes (9 failures, 3 errors); the complete file now has 18 passing cases.

CLI/TUI checks cover default-off inference, explicit opt-in, saved evidence rather than live-file substitution, repeated selection of the same path across snapshots, indexing, cancellation, history reopening, and export. Older fixtures that relied on model verification claims or missing snapshot provenance were corrected to represent the new invariant.

## Verification commands

```bash
.venv/bin/python -m unittest discover -s tests/unit
.venv/bin/python -m unittest discover -s tests/integration
.venv/bin/python -m unittest tests.test_migrations tests.test_foundation
.venv/bin/python -m tests.benchmark.scanner_accuracy

UV_CACHE_DIR=/tmp/cherub-uv-cache \
UV_TOOL_DIR=/tmp/cherub-tools UV_TOOL_BIN_DIR=/tmp/cherub-bin \
uv tool install --offline --force --reinstall --python 3.12 .
cd /tmp
/tmp/cherub-tools/foss-cherub/bin/python /tmp/cherub-import-walk.py
/tmp/cherub-tools/foss-cherub/bin/python /tmp/cherub-installed-suite.py
/tmp/cherub-tools/foss-cherub/bin/python /tmp/cherub-installed-smoke.py
```

The installed-suite driver verifies package paths resolve from the installed wheel, exposes only the test package for fixtures, and discovers unit/integration tests separately. The installed CLI smoke uses a fresh Git history with a rename and skipped files, followed by separate-process history and JSON/SARIF export checks. Python versions: source environment 3.14.10; isolated installed environment 3.12.16. Full Textual runs use the unrestricted command runner because the command sandbox's asyncio shutdown restriction was established in earlier validation.

## Stopping point

This stage closes the local evidence-isolation/unverified-AI beta boundary. No schema-enforced model output feature, larger model evaluation, PostgreSQL indexing, hosted Actions execution, automatic release tagging, or publication was added. The tiny models' earlier quality failures remain a limitation; passing these regressions is not a broad scanner/model-accuracy claim. The scanner benchmark is a seven-positive fixture regression, not proof that code is vulnerability-free.


## Final outcome — complete locally

- Python 3.14.10: 46 unit tests, 76 integration tests, 9 migration/foundation tests; **128 passed and 3 opt-in live-service checks skipped** across 131 cases.
- Installed Python 3.12.16, from `/tmp`: **131 cases, 128 passed, 3 skipped**; 73 modules imported and the scanner benchmark passed. The installed suite asserts application imports come from the isolated installed wheel.
- Scanner fixture benchmark: **7 TP, 0 FP, 0 FN**; this is a bounded regression result.
- Installed CLI smoke: fresh Git rename/skipped-file history, indexing, disabled-inference diff/finding/range review, history reconnects, JSON and SARIF passed.
- `git diff --check` passed; no database query primitives were introduced outside the database layer.
- No live model/server, PostgreSQL indexing, hosted workflow, tag, commit, or publication was run for this stage. Earlier model quality failures still apply.

The implementation is finalized at this finite local beta scope. Release publication remains a separate user action. Further model or storage work belongs to a future scope rather than this completion gate.
