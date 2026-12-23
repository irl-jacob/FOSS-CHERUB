# Contributing

Thanks for helping improve FOSS-CHERUB. Start with a small issue or a reproducible bug report. Include your Python version, operating system, command, expected result, actual result, and a minimal repository fixture when possible. Remove secrets and private source before sharing logs.

Create a branch, make focused changes, and run:

```bash
python -m unittest discover -s tests/unit
python -m unittest discover -s tests/integration
python -m unittest tests.test_migrations tests.test_foundation
python -m tests.benchmark.scanner_accuracy
```

For TUI changes, also check keyboard navigation at 80×24 and 120×36. For scanner changes, include an exact file, line, and CWE expectation in `tests/benchmark/scanner_cases.json`, plus a safe case that must not trigger it. The native scanner currently supports Python only. Document any new optional dependency or network request.

Please open ordinary bugs as issues. For suspected vulnerabilities in this project, follow [SECURITY.md](SECURITY.md) and avoid posting exploit details publicly.
