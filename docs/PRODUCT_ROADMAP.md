# Terminal product and open source readiness

## Product goal

A local security review workspace: select a finding or diff, inspect the exact source and retrieval trace, review a proposed correction, and export a useful report. The TUI is the main interface; the CLI stays scriptable. The screen should borrow the clarity of an agent transcript without pretending a scanner is an autonomous coding agent.

## Interface research and design

- A transcript-like activity area should show real task stages, failures, and cancellation. The composer should clearly distinguish review instructions from commands. The existing command registry supports sidebar, slash completion, and palette. [Claude Code's interactive workflow](https://support.claude.com/en/articles/14554922-claude-code-user-faq) is a useful interaction reference; FOSS-CHERUB must keep its own identity.
- Evidence and correction belong in separate panes. The current correction screen previews an exact snippet replacement as a unified diff and checks for stale files before applying. Further work: show line-level diff highlighting, full source context, and test results beside the proposed change. Textual has [code editor and syntax highlighting support](https://textual.textualize.io/widgets/text_area/).
- The display must remain useful at 80×24, 120×36, and 160×48, with keyboard paths for every action. These sizes have integration checks; automated screenshots alone do not replace a human visual review.

## Security data model

- CWE is a weakness classification, not proof of a specific vulnerability. Unknown CWE should remain unknown rather than silently defaulting to CWE-20. Add scanner provenance and confidence for each mapping, and allow a reviewer to correct it. Follow [MITRE's root-cause mapping guidance](https://cwe.mitre.org/documents/cwe_usage/guidance.html).
- CVE is an identifier for a specific vulnerability. The scanner no longer assigns one from a CWE or keyword search. Add a CVE association only with verified product/version evidence and a source reference; then show it as linked, not inferred. [MITRE's CWE FAQ](https://cwe.mitre.org/about/faq) explains the distinction.
- Scanner severity is a triage estimate. Do not label it CVSS. A future CVSS score needs a versioned vector and documented assumptions.
- CVD means coordinated vulnerability disclosure. A private report draft should include affected product and versions, reproduction, impact, CWE, evidence, proposed fix, reporter contact, and coordination status. No automatic submission or public posting. Follow the [OpenSSF vulnerability guide](https://oss-vulnerability-guide.openssf.org/finder-guide.html).

## Release gates

1. **Trust:** remove remaining fabricated CWE/CVSS fallbacks, test both model-present and model-absent scans with real fixtures, and validate SARIF against its schema. Add checks that source secrets do not appear in logs or exported telemetry.
2. **Correction:** keep diff preview and explicit apply; add a backup or reversible patch workflow, syntax validation, test command selection, and an audit trail. AI suggestions should be proposals with linked source evidence and no automatic write.
3. **Usability:** run a human visual review in common terminal themes and sizes. Add a guided first-run screen, clear model/scan capability status, and actionable errors for missing Semgrep or model providers.
4. **Open source:** choose and add an actual LICENSE with contributor authorization, add contribution and security reporting instructions, set up CI on supported Python versions, publish a minimal install smoke test, and document the exact dependency matrix. Remove stale web and PostgreSQL claims from package descriptions.
5. **Release:** cut a small beta with a fixture repository, known limitations, and an issue template. Measure whether users can scan, inspect, correct, and export without reading source code. Fix those failures before a stable release.

The current working tree includes a functional TUI and correction preview, but the release gates above are outstanding. No claim of production readiness should be made until they pass.
