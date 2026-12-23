# Native scanner performance

The first measurement used CPython 3.14.10, a single scanner instance with no model, and seven consecutive calls to scan_path on app/. Median elapsed time fell from 39.08 ms to 30.55 ms for the same 34 Python files and zero findings. These figures exclude process startup, SQLite and UI rendering.

Single scan smoke runs on installed Python distributions covered Rich 15.0.0 (100 files, 274 ms), Click 8.4.2 (17 files, 74 ms) and Typer 0.29.3 (34 files, 99 ms). All 151 Python files parsed, with zero alerts. These packages have no independent labels in this benchmark, so precision and recall are unknown.

## Next measurements and decisions

1. Time cold CLI startup, file discovery, parsing and rule traversal, SQLite commit, and TUI rendering separately. Use a fixed revision and isolated database. Record Python version, file and byte counts, finding counts, exclusions and hardware. Report median and p95 across 30 runs for a first scan, an unchanged repeat scan, and a one-file edit. Measure optional model inference separately.
2. If cold startup dominates, defer pandas and model imports until their callers need them. Compare end-to-end invocation through the installed CLI, including JSON serialization.
3. If repeat parsing dominates, cache per-file findings by content digest, Python grammar version and scanner rule version. Recompute changed files, drop deleted files, and reuse results only after a successful prior parse. Compare every cached result and coverage summary with a fresh scan after edits, renames and deletions.
4. If parsing still dominates large cold scans, benchmark bounded process workers against serial execution, including peak memory and stable result order. Keep serial execution for sizes where worker startup costs more than it saves.

Accept a speed change when repeated runs improve the targeted workload with identical fixture results, coverage, and provenance. Publish corpus-specific measurements alongside the command and revision. For real projects, report recall only with independently labeled ground truth.
