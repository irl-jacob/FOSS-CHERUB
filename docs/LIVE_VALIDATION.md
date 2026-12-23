# Local live-service validation — 2026-12-23

This run extends the architecture repair checks with real Ollama inference, a real PostgreSQL server, and the local steps from GitHub's official PostgreSQL workflow. The user chose **local sandbox execution only**; no GitHub-hosted job was submitted and nothing was published.

## Sources and isolation

The external example came from [GitHub's PostgreSQL service-container tutorial](https://docs.github.com/en/actions/tutorials/use-containerized-services/create-postgresql-service-containers). Its [source](https://github.com/github/docs/blob/main/content/actions/tutorials/use-containerized-services/create-postgresql-service-containers.md) supplies the workflow and `client.js`. Inspection found a PostgreSQL connection, table creation, a parameterized fixture insert, and a select; no malicious commands were observed. This inspection does not establish that arbitrary dependencies or workflows are malware-free.

Ollama 0.40.25 and PostgreSQL 18.7 were extracted from signed Arch Linux packages into `/tmp/cherub-live`. Both package signatures verified against the system Arch keyring. The [Ollama model registry](https://ollama.com/library/qwen2.5-coder) supplied `qwen2.5-coder:0.5b` (397 MB) and `qwen2.5-coder:1.5b` (986 MB); Ollama verified their content digests during download. No system service or global installation was created.

Downloads occurred separately from execution. Final execution used Bubblewrap with a sanitized read-only source copy, private PID/IPC/UTS/network namespaces, an empty environment with explicit test settings, a private temporary home, and disposable writable test data. Host home directories, Git credentials, Docker sockets, and cloud credentials were absent. Assertions confirmed that `/src` could not be written and external network connections failed. Only sandbox-local loopback connections joined the model, database, and test clients. Docker was unavailable to the user, so this was a local equivalent of the workflow steps rather than Docker/Actions runner emulation.

The npm installation used a lockfile, a prepared local cache, `--offline --ignore-scripts`, and no lifecycle hooks. The inspected `client.js` ran unchanged against the isolated PostgreSQL instance with its port supplied through the documented environment variable. The workflow's checkout reference placeholder was rendered as `actions/checkout@v6` for static validation. `actionlint` 1.7.12 accepted this example and the project's `.github/workflows/beta.yml` and `examples/workflows/foss-cherub.yml`.

## Defects found and repaired

- PostgreSQL CRUD received SQLite `?` placeholders and failed on the first repository insert. The adapter now translates canonical placeholders for psycopg2 and continues binding values separately. Live tests include values containing literal question marks and percent signs.
- Ollama completion parameters were sent at the request root. They now use the API's `options` object, and the shared `max_tokens` argument maps to `num_predict`; an explicit `num_predict` takes precedence.
- Diff/finding reviews had no output-token limit. The small model generated thousands of tokens without finishing, so review generation now has the same 1,500-token budget used by range review.
- The 0.5B model copied the verdict choices as one invalid verdict. Invalid verdicts now become `uncertain`, with zero confidence and no claim of evidential support. Responses without usable reasoning also become `uncertain` and carry an explicit diagnostic.

Protocol and parser regression tests were observed failing before their fixes. Live PostgreSQL reproduced the placeholder failure before its fix.

## SQL and workflow results

The example's install/client steps completed offline, created a `student` table, inserted its synthetic fixture, and read it back. PostgreSQL adapter checks then passed repository CRUD, reconnect durability, rollback of an inner savepoint, rollback of an outer transaction, and preservation of caller-owned pending work.

The reusable checks in `tests/integration/test_live_services.py` use a unique schema for every test and remove it afterward. The ephemeral PostgreSQL clusters were stopped after testing. Application SQLite persistence, migrations, history, and exports remain covered by the full suite and real model CLI runs.

PostgreSQL coverage is **adapter CRUD and transactions against an existing compatible schema**. Application migrations and FTS remain SQLite-specific; this run does not certify a complete PostgreSQL indexing/retrieval backend. The adapter documentation now states this boundary.

## Model results

The native Ollama and local OpenAI-compatible endpoints returned real completions. A deterministic short request produced `OK` in two tokens under an eight-token limit. Diff, finding, and range CLI workflows ran against a synthetic Git repository containing a SQL-injection regression and saved their results in SQLite.

The 0.5B model is not reliable for vulnerability adjudication: it gave contradictory reasoning, invented an `app.py:42` citation, and failed to return valid range-review JSON. Scanner findings survived; invalid range output was recorded as incomplete inference. The invalid-verdict parser regression covers the exact malformed verdict observed. Generated conclusions remain unverified.

The 1.5B model also failed the quality check. Its diff review marked the unsafe concatenated SQL query `false_positive` with confidence 1.0 and incorrectly called concatenation safe. Its finding response lacked usable structured reasoning; its range response again failed JSON decoding. These are **quality failures**, despite successful model loading, HTTP requests, and persisted workflow results. Neither tiny model is approved as a security gate. The deterministic scanner's SQL-injection finding remained present in both range reports.

| Check | Result |
| --- | --- |
| Native Ollama and local OpenAI-compatible generation | Passed with both downloaded models |
| Diff/finding CLI execution and SQLite persistence | Completed; model reasoning was unreliable |
| Range scanner finding retention and invalid-model-output handling | Passed; both models' inference was incomplete |
| 0.5B/1.5B vulnerability judgment and required JSON output | Failed quality/format checks |
| Official SQL workflow local install/client steps | Passed in the offline sandbox |
| PostgreSQL CRUD, reconnect, and transaction/savepoint rollback | Passed |
| Isolation assertions and actionlint | Passed |

Both model servers and the disposable database servers were stopped after execution. Models and logs remain under `/tmp/cherub-live`; they are temporary and may be removed by the operating system.

## Reproduction

Temporary binaries, models, fixtures, drivers, and logs are under `/tmp/cherub-live`; these are machine-local test artifacts rather than shipped dependencies. The reusable tests accept explicit live-service opt-ins:

```bash
FOSS_CHERUB_TEST_OLLAMA_URL=http://127.0.0.1:11439 \
FOSS_CHERUB_TEST_OLLAMA_MODEL=qwen2.5-coder:0.5b \
.venv/bin/python -m unittest tests.integration.test_live_services.TestLiveOllama

# Requires psycopg2 and a disposable PostgreSQL database with schema privileges.
FOSS_CHERUB_TEST_POSTGRES=1 \
DB_HOST=127.0.0.1 DB_PORT=15439 DB_NAME=postgres \
DB_USER=postgres DB_PASSWORD=postgres \
.venv/bin/python -m unittest tests.integration.test_live_services.TestLivePostgres
```

The local execution drivers were:

```bash
bash /tmp/cherub-live/run-sandbox.sh /venv/bin/python /work/verify-isolation.py
bash /tmp/cherub-live/run-sandbox.sh /venv/bin/python /work/sql-workflow-check.py
bash /tmp/cherub-live/run-sandbox.sh /venv/bin/python /work/live-model-check.py qwen2.5-coder:0.5b
bash /tmp/cherub-live/run-sandbox.sh /venv/bin/python /work/live-model-check.py qwen2.5-coder:1.5b
/tmp/cherub-live/actionlint/actionlint \
  /tmp/cherub-live/workflow/postgres.yml \
  .github/workflows/beta.yml examples/workflows/foss-cherub.yml
```

The runtime versions were Python 3.14.10, Ollama 0.40.25, PostgreSQL 18.7, Node 26.13.0, npm's `pg` 8.23.1, psycopg2 2.9.13, and actionlint 1.7.12. The upstream example uses Node 20 in its container variant; this run verifies its script on the local Node runtime.


## Artifact identities

The downloaded model manifests identified `qwen2.5-coder:0.5b` as `4ff64a7f502a` and `qwen2.5-coder:1.5b` as `d7372fd82851`. The main model blobs were respectively `20693aeb02c63304e263a72453b6ab89e1c700a87c6948cac523ac1e6f7cade0` and `29d8c98fa6b098e200069bfb88b9508dc3e85586d20cba59f8dda9a808165104`.

SHA-256 identifiers for the downloaded/example artifacts:

| Artifact | SHA-256 |
| --- | --- |
| Signed Ollama package | `ea302e6869be948a5c5e68062ae63960b717ae622845c58f4a462aac58ea8e4d` |
| Signed PostgreSQL package | `e3957943218cd6559225388aa2a7ff1c41bf903cb27e1c8656069f8c3d634f36` |
| Rendered example workflow | `d75630a329d01d8fed34d5a31d332050059df0058f68db54c0ca71ea854f3442` |
| Unchanged example client | `02144c0960f1239aeacfbad585ce091374225ec66d20a510800489a1c42d9fdd` |


## Final regression gate

After the repairs, Python 3.14.10 passed 46 unit tests, 55 integration tests (three live-service checks skipped in this ordinary run), and nine migration/foundation tests. An isolated Python 3.12.16 installation imported all 73 modules and ran the complete 110-test suite: **107 passed, three live opt-ins skipped**. All three live-service checks were exercised separately in the offline sandbox; native/OpenAI connectivity also passed for both model sizes. These connectivity passes do not override the model quality failures above.

The scanner benchmark remained **7 TP, 0 FP, 0 FN**. Installed CLI history/export/offline smoke tests, actionlint, and `git diff --check` passed. Final checks confirmed no task Ollama listener remained on host port 11439; the isolated PostgreSQL servers had already shut down cleanly.

The final ordinary verification commands were:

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

Textual suite execution used the unrestricted runner because its asyncio thread shutdown hangs inside the command sandbox. The external workflow/model/SQL execution still used the explicit network-disabled Bubblewrap sandbox described above.
