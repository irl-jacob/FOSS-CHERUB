# Archived Legacy PostgreSQL & NVD/CVE Tooling

This directory contains historical scripts from the pre-CRAG PostgreSQL + Streamlit era of FOSS-CHERUB. They are **not** part of the active local-first SQLite runtime (`backend/api.py`, `cli/`, `crag/`, `db/`).

## Contents

- `import_cve.py` — Legacy NVD 1.1 JSON feed + MITRE CWE XML importer
- `import_cvd.py` — NVD API 2.0 CVE importer
- `nvd_sync.py` — NVD API 2.0 recent CVE sync script
- `cwe_classifier.py` — Legacy CWE enrichment helper (for the retired port-8080 service)
- `init.sql` — PostgreSQL `cve` table initialization & sample seed data
- `database_schema.sql` — Legacy PostgreSQL schema
- `docker-compose.yml` — Optional PostgreSQL 15 development container definition
- `ENHANCED_FEATURES.md` — Historical feature notes

## Security Note

- Always provide credentials via environment variables (`NVD_API_KEY`, `DB_PASSWORD` / `POSTGRES_PASSWORD`) and never commit API keys or passwords.
- Any previously exposed NVD API key should be revoked and rotated.
