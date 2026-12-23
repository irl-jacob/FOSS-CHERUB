# Research: Aesthetic, High-Signal GitHub README Best Practices

Primary-source findings for designing a clean, scannable, light/dark-mode-safe `README.md` for developer CLI/TUI tools, mapped to `FOSS-CHERUB`.

---

## 1. Primary Sources & Empirical Conventions

### GitHub Official Documentation & Changelog

1. **About READMEs** — [GitHub Docs: About READMEs](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-readmes)
   - Answer five core questions: (1) what the project does, (2) why it is useful, (3) how users get started, (4) where users get help, (5) who maintains and contributes.
   - Files larger than **500 KiB** are truncated on GitHub.
   - Any Markdown file with **two or more headings** automatically gets an **Outline** navigation menu in GitHub's header, making manual top-of-file Tables of Contents redundant clutter for short/medium READMEs.
   - Use **relative links** (`docs/FINAL_BETA_PLAN.md`, `SECURITY.md`, `examples/workflows/foss-cherub.yml`) so navigation works across forks, tags, branches, and local clones.

2. **Basic Writing & Formatting Syntax** — [GitHub Docs: Basic syntax](https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/basic-writing-and-formatting-syntax)
   - **Alerts (admonitions):** `> [!NOTE]`, `> [!TIP]`, `> [!IMPORTANT]`, `> [!WARNING]`, `> [!CAUTION]`. Use sparingly (1–2 per README) for high-stakes prerequisites or trust caveats; avoid nesting alerts inside lists or `<details>` blocks.
   - **Section anchors:** GitHub auto-generates lowercase hyphenated heading anchors.

3. **Theme-Aware Visuals (`<picture>` + `prefers-color-scheme`)** — [GitHub Changelog: Theme context GA](https://github.blog/changelog/2022-08-15-specify-theme-context-for-images-in-markdown-ga/)
   - Use HTML5 `<picture>` with `prefers-color-scheme` rather than the deprecated `#gh-light-mode-only` / `#gh-dark-mode-only` URL fragments:
     ```html
     <picture>
       <source media="(prefers-color-scheme: dark)" srcset="assets/preview-dark.svg">
       <source media="(prefers-color-scheme: light)" srcset="assets/preview-light.svg">
       <img alt="FOSS-CHERUB terminal workspace" src="assets/preview-light.svg">
     </picture>
     ```
   - Keep light and dark assets identical in aspect ratio to avoid layout shift.

4. **Advanced Formatting** — [GitHub Docs: Working with advanced formatting](https://docs.github.com/en/get-started/writing-on-github/working-with-advanced-formatting)
   - **Collapsed sections (`<details>` / `<summary>`):** [Collapsed sections](https://docs.github.com/en/get-started/writing-on-github/working-with-advanced-formatting/organizing-information-with-collapsed-sections) — always leave a blank line after `</summary>` and before `</details>` so GFM parses inner tables, headings, and code blocks.
   - **Copyable code blocks:** [Code blocks](https://docs.github.com/en/get-started/writing-on-github/working-with-advanced-formatting/creating-and-highlighting-code-blocks) — tag language (`sh`, `yaml`, `json`) for syntax highlighting and one-click copy; omit `$ ` prompt prefixes and prose inside command blocks so copied snippets execute cleanly.
   - **Tables:** [Tables](https://docs.github.com/en/get-started/writing-on-github/working-with-advanced-formatting/organizing-information-with-tables) — require a blank line before the table; keep cells short.
   - **Mermaid diagrams:** [Mermaid diagrams](https://docs.github.com/en/get-started/writing-on-github/working-with-advanced-formatting/creating-mermaid-diagrams) — adapt automatically to GitHub light and dark themes when default styling is preserved.

### High-Signal Open-Source CLI/TUI & Security Conventions

1. **Astral (`uv`, `ruff`)** — [`astral-sh/uv`](https://github.com/astral-sh/uv/blob/main/README.md), [`astral-sh/ruff`](https://github.com/astral-sh/ruff/blob/main/README.md)
   - **Above-the-fold discipline:** Clean `<h1>` + 1-sentence pitch + at most a tight row of verified badges, followed immediately by **Highlights** (bold-lead bullets) and single-purpose **Installation** blocks.
   - **Progressive disclosure:** Keep deep configuration tables and developer commands out of the primary reading path using `<details>` or linked docs.

2. **Textualize (`textual`, `rich`, `rich-cli`)** — [`Textualize/textual`](https://github.com/Textualize/textual/blob/main/README.md), [`Textualize/rich`](https://github.com/Textualize/rich/blob/main/README.md), [`Textualize/rich-cli`](https://github.com/Textualize/rich-cli/blob/main/README.md)
   - **Show, don't just tell:** Terminal/TUI tools benefit significantly from a crisp vector SVG screenshot near the top.
   - Textual supports native SVG screenshot export (`app.save_screenshot()` / `Ctrl+P` -> *Save an SVG screenshot*) so previews stay sharp on Retina displays without large GIFs or blurry PNGs.

3. **GitHub CLI (`cli/cli`)** — [`cli/cli`](https://github.com/cli/cli)
   - **Top-to-bottom funnel:** Title + tagline -> visual/quick taste of 2–3 commands -> Install -> Core command workflows -> Development/Security/License.

4. **OpenSSF Best Practices Badge Criteria** — [OpenSSF Best Practices Criteria](https://github.com/ossf/best-practices-badge/blob/main/docs/criteria.md)
   - **`description_good`:** Plain-language summary of what the software does and what problem it solves with minimal jargon.
   - **`documentation_basics`:** Explicitly document how to **install**, **start**, **use** (concrete examples), and **use securely** (including explicit non-guarantees/guardrails).

---

## 2. Aesthetic & Formatting Principles

- **No badge spam or broken badges:** Limit badges to 2–3 verifiable signals (e.g., `Python >=3.10`, `License: MIT`, GitHub Actions CI status on `main`). Do not add PyPI badges unless a package is published there.
- **Short paragraphs & bold-lead bullets:** Keep paragraphs to `<= 3` lines; start bullets with **bold phrases** (`**Deterministic AST rules:** ...`).
- **One task per code block:** Never mix install, local run, and CI setup inside a single fenced block because GitHub's copy button copies the entire block.
- **Light + dark mode safety:** Use theme-aware `<picture>` tags for screenshots/logos and default-themed Mermaid for any architecture/flow visual.

---

## 3. Concrete Friction in Current `README.md`

1. **Combined Quickstart code block:** Install (`uv tool install .`), local review (`foss-cherub review range ...`), and CI copy (`mkdir -p .github/workflows && cp ...`) share one fenced block.
2. **Dense 4–6 line prose blocks:** Key facts (exit codes `0` / `2` / `1`, supported CWEs, default-off inference, and trust invariants) sit inside multi-sentence paragraphs instead of scannable bullets or compact tables.
3. **No visual TUI/CLI preview:** Mentions the Textual TUI (`foss-cherub` / `/range ...`) in prose without showing what it looks like.
4. **Outdated release-status phrasing:** Still states `planned v1.0.0 tag` and `Release tagging and publication remain pending` even though `v1.0.0` is now tagged on `main`.
5. **Secondary env-var details at top-level weight:** The 4-row OpenAI-compatible env table can live inside a `<details>` block so the 80% offline/`--no-llm` flow stays uncluttered.

---

## 4. Recommended Structure for `FOSS-CHERUB/README.md`

Target length: ~80–110 lines, preserving FOSS-CHERUB's direct, non-hyped house style (seen in `docs/ARCHITECTURE_RESEARCH.md` and `docs/FINAL_BETA_PLAN.md`):

1. **Header (`# FOSS-CHERUB`)**: 1-sentence pitch + 2–3 verified badges (`Python 3.10+`, `MIT`, `CI`).
2. **Highlights**: 4 concise bold-lead bullets covering native Python AST rules (`CWE-89`, `CWE-95`, `CWE-78`), CLI + Textual TUI parity, default-off opt-in LLM observations (always marked unverified), and snapshot-scoped retrieval.
3. **Visual preview (optional once captured)**: Theme-aware `<picture>` embedding light/dark SVG screenshots of the Textual workspace.
4. **`## Quickstart`**: Separate copyable blocks for (a) Install (`uv tool install .` / `pipx install .`), (b) Local range review, and (c) Interactive TUI (`foss-cherub` + `/range`).
5. **`## Outputs, Exit Codes & GitHub Actions`**: Mini bullet/table for `--output terminal|json|markdown` and exit codes `0` / `2` / `1`, plus the [workflow example](examples/workflows/foss-cherub.yml) link and a concise `> [!NOTE]` on `@v1.0.0` and fork-PR token safety.
6. **`## Optional LLM Inference`**: Default-off statement + `> [!IMPORTANT]` unverified-suggestions boundary + `<details>` block containing the environment variable table.
7. **`## Scope & Guarantees`**: Compact bulleted trust invariants (narrow AST scope, no CVE assignment, snapshot-isolated retrieval, tiny models failed quality checks).
8. **`## Development & Links`**: Collapsible or compact dev/test commands + relative links to `CONTRIBUTING.md`, `SECURITY.md`, `docs/FINAL_BETA_PLAN.md`, `docs/SCANNER_PERFORMANCE.md`, and `LICENSE`.
