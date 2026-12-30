# Beginner-Friendly TUI Dashboard, Multi-Provider LLM Setup, Verification & Real CWE/CVE Research

**Research date:** 2026-12-30  
**Scope:** Primary-source investigation for turning FOSS-CHERUB into a visually appealing, non-technical-user-friendly Textual TUI security dashboard with first-run Gemini / OpenAI / Anthropic (plus local/offline) setup, post-scan LLM vulnerability verification in plain English, and zero-fabrication real CWE/CVE lookups.  
**Verification boundary:** No product code was modified, no packages were installed, and no live external LLM/CVE API requests were sent during this research. Every claim is cited to its owning repository file + line range, the installed `.venv` `textual==8.2.8` runtime, or first-party external documentation.

> [!NOTE]
> **Relation to prior repo notes:** [docs/AI_REVIEW_TRUST_RESEARCH.md](file:///home/jam/Projects/FOSS-CHERUB/docs/AI_REVIEW_TRUST_RESEARCH.md) defines the repository's trust and abstention policy. [docs/LLM_SECURITY_SCANNER_GAP_RESEARCH.md](file:///home/jam/Projects/FOSS-CHERUB/docs/LLM_SECURITY_SCANNER_GAP_RESEARCH.md) audited an earlier snapshot (`2026-12-28`, before multi-language rules in [scanner/rules.py](file:///home/jam/Projects/FOSS-CHERUB/scanner/rules.py) and system/user prompt isolation in [crag/review.py](file:///home/jam/Projects/FOSS-CHERUB/crag/review.py) landed). All code observations below reflect the current tree on disk.

---

## Executive Summary

1. **Current TUI is built for Neovim power users, not beginners.** [app/tui/app.py](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py) opens into a diff-review form surrounded by modal Vim chrome (`NORMAL`/`INSERT`/`COMMAND`, `1:review.md`…`6:init.conf`, `Telescope`, `Split`), raw JSON output dumps, and insider jargon (`CRAG`, `CWE`, `snapshot`, `experimental AI`). Its muted text (`#565f89`) fails WCAG 2.1 AA contrast at **2.76:1** and **2.91:1**, and unfocused borders (`#292e42`) measure **1.27:1**–**1.34:1**.
2. **Textual `8.2.8` (already installed) ships everything needed for a modern dashboard.** All 42 widgets—including `Digits`, `Sparkline`, `ProgressBar`, `Collapsible`, `Rule`, `LoadingIndicator`, `TabbedContent`, `ModalScreen`, `DirectoryTree`, `RadioSet`, `Switch`, `Tooltip`, and 21 built-in themes—plus CSS/property animations (`Widget.animate`) are already available with zero new UI dependencies.
3. **Supporting Gemini, OpenAI, and Anthropic cleanly requires minimal adapter work—plus safer key storage.** Google Gemini exposes an OpenAI-compatible endpoint (`https://generativelanguage.googleapis.com/v1beta/openai/`). Anthropic recommends its native Messages API (`https://api.anthropic.com/v1/messages` with `x-api-key`, `anthropic-version`, and `output_config.format`) because its OpenAI-compat layer rejects `json_object` and `text` `response_format` values and does not support the Responses API. Today, [crag/llm/openai_compat.py](file:///home/jam/Projects/FOSS-CHERUB/crag/llm/openai_compat.py) defaults to the obsolete `gpt-3.5-turbo`, and [crag/provider_config.py](file:///home/jam/Projects/FOSS-CHERUB/crag/provider_config.py) saves settings with default umask (no `0o600`). Pair a 5-step first-run `ModalScreen` setup wizard with optional OS `keyring` storage (plus safe headless Linux fallback and explicit env-var detection).
4. **Post-scan verification must separate deterministic facts from AI explanation.** After [scanner/rules.py](file:///home/jam/Projects/FOSS-CHERUB/scanner/rules.py) finds candidate issues, run an optional bounded verification pass grounded in enclosing/cross-file CRAG context using a strict JSON Schema (`verdict`, `one_line_summary`, `why_not_to_use`, `suggested_fix_code`, `suggested_fix_steps`, `why_fix_works`, `evidence_lines`, `plain_confidence`). Consistent with [docs/AI_REVIEW_TRUST_RESEARCH.md](file:///home/jam/Projects/FOSS-CHERUB/docs/AI_REVIEW_TRUST_RESEARCH.md), never claim *"100% mathematically proven"* and never auto-suppress deterministic scanner findings.
5. **Real CWE and CVE data come from three free, official APIs—with strict epistemic labeling.**
   - **MITRE CWE REST API v1** (`https://cwe-api.mitre.org/api/v1/cwe/weakness/{id}`) for official weakness descriptions, `PotentialMitigations`, and `ObservedExamples`.
   - **NIST NVD API 2.0** (`https://services.nvd.nist.gov/rest/json/cves/2.0`) for public example CVEs by `cweId` (strictly labeled *"Similar real-world examples"*, never attributed to the user's custom code).
   - **OSV.dev API v1** (`https://api.osv.dev/v1/querybatch` + `GET /v1/vulns/{id}`) for **actual** package/version CVEs, GHSAs, and fixed versions when scanning dependency manifests/lockfiles.
   This preserves [tests/unit/test_cve_integrity.py](file:///home/jam/Projects/FOSS-CHERUB/tests/unit/test_cve_integrity.py)'s no-fabricated-CVE guarantee.

---

## Pillar A — Current UX Critique & Beginner-Friendly TUI Dashboard Design

### A.1 Primary-Source Friction Audit of the Current TUI

Direct inspection of [app/tui/app.py](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py), [app/tui/workspace.tcss](file:///home/jam/Projects/FOSS-CHERUB/app/tui/workspace.tcss), and [app/tui/commands.py](file:///home/jam/Projects/FOSS-CHERUB/app/tui/commands.py) identifies concrete barriers for a non-technical or first-time user:

| Friction Category | Observed in Current Source | Impact on First-Time / Non-Technical User |
| --- | --- | --- |
| **Neovim modal chrome & hidden navigation** | Buffer tabs are named `1:review.md`, `2:findings.qf`, `3:patch.diff`, `4:history.log`, `5:crag.graph`, `6:init.conf` ([app.py:24-31](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py#L24-L31)); sidebar footer says `NORMAL: j/k H/L i : /` ([app.py:85](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py#L85)); status bar shows `NORMAL`/`INSERT`/`COMMAND` ([app.py:157-161](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py#L157-L161)); palette is titled `Telescope` and right pane `SPLIT · EVIDENCE` ([app.py:45, 169](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py#L45)); `on_key` intercepts single letters `i`, `j`, `k`, `g`, `G`, `H`, `L`, `e`, `b`, `1-6`, `:`, `/` ([app.py:282-327](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py#L282-L327)). | Users unfamiliar with Vim/Neovim do not know what `.qf`, `crag.graph`, `init.conf`, `Telescope`, or `NORMAL` mean, and accidental keypresses jump screens or open command mode. |
| **Wrong landing screen & weak empty state** | `ContentSwitcher(initial="review")` lands on a blank diff-review `TextArea` with instructions saying *"Type /scan to check Python files"* ([app.py:92-99](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py#L92-L99)). There is no home overview, health score, severity count, or 1-click "Scan this folder" CTA. | A user launching `foss-cherub` ([app/cli/main.py:78-82](file:///home/jam/Projects/FOSS-CHERUB/app/cli/main.py#L78-L82)) stares at an empty code box with no idea where to click first. |
| **No visual summary / dashboard hierarchy** | Findings appear only as a flat 6-column `DataTable` (`Severity`, `File`, `Line`, `CWE`, `Source`, `Verification`) inside tab 2 ([app.py:189](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py#L189)). There are no KPI cards, charts, severity pills, progress bars, or plain-English issue titles. | Users cannot tell at a glance *"Am I safe?"*, *"How many serious problems exist?"*, or *"What should I fix first?"*. |
| **Raw JSON dumps exposed to users** | Clicking a finding renders `json.dumps(row, indent=2)` in `#evidence` ([app.py:553](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py#L553)). Scan/index tasks dump raw JSON into `#result` ([app.py:534](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py#L534)). Intelligence tab dumps `json.dumps(trace.evaluation, indent=2)` ([app.py:415](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py#L415)). Clicking "Investigate selected finding" dumps raw JSON into `#task-input` ([app.py:490-493](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py#L490-L493)). | Intimidating, unreadable walls of curly braces and internal DB field names (`retrieval_state`, `snapshot_id`, `taint_flow`). |
| **Jargon throughout labels & hints** | `CRAG`, `CWE`, `CVE unassigned`, `openai-compat`, `qwen-local`, `sentence-transformers`, `saved snapshots`, `Experimental AI (unverified)`, `Embedding provider`, `Allow OpenAI-compatible providers`, `Review commit range`, `HEAD` ([app.py:94-154, 550](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py#L94-L154)). Note also [app.py:94](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py#L94) still says *"check Python files"* even though [scanner/rules.py](file:///home/jam/Projects/FOSS-CHERUB/scanner/rules.py) scans Python, JS/TS, Java, C/C++, secrets, and GitHub Actions workflows. | Non-developers cannot parse settings or understand scan coverage. |
| **Cluttered controls & buried setup** | All 4 workflows share one form whose fields swap via `Select` ([app.py:95-107, 439-443](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py#L95-L107)). Settings live in tab 6 with raw provider IDs and no API key entry field—users are told *"Credentials stay in environment variables"* ([app.py:138](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py#L138)). | Non-technical users cannot easily connect Gemini/OpenAI/Anthropic without editing shell dotfiles. |
| **No scan progress feedback or guided flow** | Running a scan only updates a single status-line timer string (`Running · scan · 3s · abc12345`) ([app.py:391-393](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py#L391-L393)). No `ProgressBar`, step indicator, or friendly completion summary appears. | Looks frozen or cryptic during scans and AI checks. |
| **Hidden responsive panes** | Sidebar hides below 120 columns; right evidence pane hides below 90 columns ([app.py:386-389](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py#L386-L389)). Users on an 80×24 or half-screen terminal see neither navigation links nor evidence without knowing `Ctrl+B`/`Ctrl+E`. | Critical actions and explanations vanish unexpectedly on narrow terminals. |
| **Color-only / low-contrast styling** | Measured WCAG 2.1 contrast ratios on [workspace.tcss](file:///home/jam/Projects/FOSS-CHERUB/app/tui/workspace.tcss) (computed programmatically below). Also relies on a custom theme rather than respecting built-in accessible themes or `NO_COLOR`. | Fails readability guidelines for low-vision users and harsh/bright rooms. |

#### Measured WCAG 2.1 Contrast Audit of [app/tui/workspace.tcss](file:///home/jam/Projects/FOSS-CHERUB/app/tui/workspace.tcss)

Against [WCAG 2.1 SC 1.4.3 (minimum 4.5:1 normal text)](https://www.w3.org/WAI/WCAG21/Understanding/contrast-minimum.html), [SC 1.4.11 (minimum 3.0:1 non-text UI components/borders)](https://www.w3.org/WAI/WCAG21/Understanding/non-text-contrast.html), and [SC 1.4.1 (do not use color alone)](https://www.w3.org/WAI/WCAG21/Understanding/use-of-color.html):

| Token / Usage in `workspace.tcss` | Foreground / Background | Ratio | WCAG 2.1 Result |
| --- | --- | --- | --- |
| `.muted`, `.explorer-footer`, `.buffer-tab`, `Footer` (primary bg) | `#565f89` on `#1a1b26` | **2.76:1** | ❌ Fails AA text (4.5:1) & non-text (3.0:1) |
| `.muted`, `.explorer-footer`, `.buffer-tab`, `Footer` (surface bg) | `#565f89` on `#16161e` | **2.91:1** | ❌ Fails AA text (4.5:1) & non-text (3.0:1) |
| Unfocused borders (`#header-bar`, `#navigation`, `Input`, `DataTable`) | `#292e42` on `#1a1b26` / `#16161e` | **1.27:1 / 1.34:1** | ❌ Fails non-text UI contrast (3.0:1) |
| Explorer / tab inactive text | `#a9b1d6` on `#16161e` | **8.52:1** | ✅ Passes AA/AAA |
| Primary foreground | `#c0caf5` on `#1a1b26` | **10.59:1** | ✅ Passes AA/AAA |
| Page title / Brand / Status badges / Primary button | `#7aa2f7`, `#16161e`, `#ffffff` | **6.68:1–9.96:1** | ✅ Passes AA |
| **Proposed muted text** | `#9aa5ce` on `#1a1b26` / `#16161e` | **7.04:1 / 7.41:1** | ✅ Passes AA/AAA |
| **Proposed structural border** | `#5f6a91` on `#16161e` | **3.39:1** | ✅ Passes SC 1.4.11 (3.0:1) |

Also honor the [`NO_COLOR` standard](https://no-color.org/) (disable ANSI styling when `NO_COLOR` is non-empty) and pair every severity color with a text + symbol prefix (`[!] CRITICAL`, `[▲] HIGH`, `[•] MEDIUM`, `[i] LOW`) so color is never the sole carrier of meaning (WCAG 2.1 SC 1.4.1).

---

### A.2 Native Capabilities Verified in Installed `textual==8.2.8`

Directly verified via Python introspection against `/home/jam/Projects/FOSS-CHERUB/.venv/lib/python3.12/site-packages/textual/__init__.py` (`textual 8.2.8`) and [Textual official docs](https://textual.textualize.io/):

- **Widgets (`textual.widgets.__all__`, 42 built-in):**  
  `Button`, `Checkbox`, `Collapsible`, `ContentSwitcher`, `DataTable`, `Digits`, `DirectoryTree`, `Footer`, `Header`, `HelpPanel`, `Input`, `KeyPanel`, `Label`, `Link`, `ListItem`, `ListView`, `LoadingIndicator`, `Log`, `Markdown`, `MarkdownViewer`, `MaskedInput`, `OptionList`, `Placeholder`, `Pretty`, `ProgressBar`, `RadioButton`, `RadioSet`, `RichLog`, `Rule`, `Select`, `SelectionList`, `Sparkline`, `Static`, `Switch`, `Tab`, `TabbedContent`, `TabPane`, `Tabs`, `TextArea`, `Tooltip`, `Tree`, `Welcome`.
- **Screens (`textual.screen`):** `Screen`, `ModalScreen` (dims background and takes precedence over app bindings — ideal for first-run setup wizard, confirmation dialogs, and full-detail finding inspector), `SystemModalScreen`.
- **Layout containers (`textual.containers`):** `Grid`, `ItemGrid`, `Horizontal`, `HorizontalGroup`, `Vertical`, `VerticalGroup`, `VerticalScroll`, `HorizontalScroll`, `Center`, `CenterMiddle`, `Middle`, `Right`, `Container`.
- **21 Built-in Themes (`textual.theme.BUILTIN_THEMES`):**  
  `ansi-dark`, `ansi-light`, `atom-one-dark`, `atom-one-light`, `catppuccin-frappe`, `catppuccin-latte`, `catppuccin-macchiato`, `catppuccin-mocha`, `dracula`, `flexoki`, `gruvbox`, `monokai`, `nord`, `rose-pine`, `rose-pine-dawn`, `rose-pine-moon`, `solarized-dark`, `solarized-light`, `textual-dark`, `textual-light`, `tokyo-night`.  
  *(Shipping a theme picker in Settings using built-in themes instantly gives users light, dark, and high-readability options with zero extra maintenance.)*
- **Polish & Motion:** `Widget.animate(...)` supports easing (`in_out_cubic`, etc.), `duration`, `delay`, `on_complete`; `Widget.border_title` creates clean titled card boxes (`╭─ Critical Issues ──╮`); `Widget.tooltip` adds beginner-friendly hover explanations; `MaskedInput` / `Input(password=True)` masks pasted API keys.

---

### A.3 Modern Beginner-First TUI Dashboard Wireframe & Architecture

Design principles:
1. **Plain English first, technical IDs second.** Default UI speaks in everyday outcomes (*"Password or secret saved in code"*, *"AI checked — looks risky"*, *"Needs a human look"*). Technical details (`CWE-89`, `snapshot_id`, raw JSON, retrieval scores) live inside a collapsed **`Collapsible("Technical details")`** toggle.
2. **Progressive disclosure.** Home Dashboard shows 4 big numbers + 1 clear button. Clicking any finding opens a readable **Finding Card** with a side-by-side Before / Suggested Fix diff and *"Why not to do this"* / *"Why this fix works"*.
3. **Mouse + arrow keys by default; Vim keys opt-in.** Replace default Neovim modal behavior with a **`Settings → Power User / Vim Keys`** toggle (default `False` for new users, `True` selectable or triggered via `FOSS_CHERUB_VIM_KEYS=1`) so existing Vim fans keep `j/k`, `H/L`, `:`, `/` while beginners never accidentally trigger modal commands.
4. **Always-visible top navigation.** Use clean `TabbedContent` / clickable top bar tabs (`Home`, `Issues`, `Fix Preview`, `History`, `Settings`) rather than a hidden 120-col-only sidebar, so navigation stays visible even at 80×24.

#### Wireframe — Home Dashboard (120×36)

```text
┌─ ◈ FOSS-CHERUB ─────────── my-web-app  [AI: Gemini Flash ✓]  [Theme] [?] ─┐
│  [ Home ]  [ Issues (7) ]  [ Fix Preview ]  [ History ]  [ Settings ]     │
├───────────────────────────────────────────────────────────────────────────┤
│                                                                           │
│  Security Health Overview              ┌───────────────────────────────┐  │
│  Last checked: 2 mins ago · 48 files   │   [ ▶ Scan this folder ]      │  │
│                                        │   [   Check with AI (7) ]     │  │
│  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────────────┐  │
│  │  CRITICAL   │ │    HIGH     │ │   MEDIUM    │ │   AI CHECKED        │  │
│  │    ██  2    │ │    █▓  3    │ │    ░░  2    │ │   ✓ 5 / 7 reviewed  │  │
│  └─────────────┘ └─────────────┘ └─────────────┘ └─────────────────────┘  │
│                                                                           │
│  Scan Progress / Recent Trend                                             │
│  ████████████████████░░░░  Checking issue 5 of 7... (db.py:42)            │
│  Findings across last 5 scans: ▁▃▅▇▅                                      │
│                                                                           │
│  Start Here — Top Issues to Review                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐  │
│  │ [!] CRITICAL  db.py:42   "User input goes straight into a DB query" │  │
│  │     AI Check: Likely vulnerable · CWE-89 · [ Open explanation → ]   │  │
│  ├─────────────────────────────────────────────────────────────────────┤  │
│  │ [!] CRITICAL  app.py:18  "Secret API key is written in your code"   │  │
│  │     AI Check: Needs human check · CWE-798 · [ Open explanation → ]  │  │
│  └─────────────────────────────────────────────────────────────────────┘  │
│                                                                           │
├───────────────────────────────────────────────────────────────────────────┤
│  ↑↓ Move · Enter Open · S Scan · A Check with AI · ? Help · Q Quit        │
└───────────────────────────────────────────────────────────────────────────┘
```

#### Wireframe — Plain-English Finding Detail Card (`Issues` / Detail Modal)

```text
┌─ [!] CRITICAL · Likely vulnerable (AI-checked — worth reviewing) ─────────┐
│  db.py, line 42 · User input is pasted directly into a database command   │
├───────────────────────────────────────────────────────────────────────────┤
│  One-line summary                                                         │
│  Someone could type special characters into the search box and read or    │
│  delete records they shouldn't see.                                       │
│                                                                           │
│  Why not to use this code                                                 │
│  Right now the app glues the user's words straight into the instruction   │
│  sent to the database — like letting a stranger rewrite a bank teller's   │
│  form before handing it over.                                             │
│                                                                           │
│  Suggested fix (side-by-side)                                             │
│  ┌─ Current code (risky) ───────────┬─ Suggested fix (safer) ──────────┐  │
│  │ 42: query = f"SELECT * FROM u.." │ 42: cur.execute(                 │  │
│  │ 43: cur.execute(query)           │ 43:   "SELECT * FROM u WHERE..", │  │
│  │                                  │ 44:   (username,))               │  │
│  └──────────────────────────────────┴──────────────────────────────────┘  │
│  Steps: 1) Replace the f-string with `?` placeholder. 2) Pass `(name,)`   │
│  separately as the second argument.                                       │
│                                                                           │
│  Why this fix works                                                       │
│  The database now treats whatever the user typed strictly as plain text   │
│  data, never as a command it should obey.                                 │
│                                                                           │
│  Reference IDs (Official sources)                                         │
│  • Weakness class: CWE-89 (SQL Injection) — MITRE CWE API                 │
│  • Similar real-world examples (NOT a claim about your code):             │
│    CVE-xxxx-yyyy — example description · [view MITRE/NVD link]            │
│  • Dependencies affected: None (custom source finding, not a library CVE) │
│                                                                           │
│  ▸ Technical details (lines cited, AI verdict notes, raw JSON) [collapsed]│
│                                                                           │
│  [ Preview & Apply Fix ]  [ Re-check with AI ]  [ Back to Issues ]        │
└───────────────────────────────────────────────────────────────────────────┘
```

#### Friendly Empty States & Test Compatibility
- Before the first scan: show a centered `Welcome` card with **3 simple bullets** (1. *"Scan this folder"* — runs locally, never uploads code; 2. *"Optional AI check"* — explains findings in plain English using your chosen AI; 3. *"Preview fixes safely"* — always shows a before/after diff before touching any file).
- Keep stable CSS IDs or provide a compatibility alias map when refactoring [tests/integration/test_tui_screens.py](file:///home/jam/Projects/FOSS-CHERUB/tests/integration/test_tui_screens.py) so layout/persistence/cancel guarantees stay tested.

---

## Pillar B — First-Run Setup Wizard & Official Provider APIs

### B.1 Official First-Party API Comparison (Gemini, OpenAI, Anthropic, Ollama)

Model IDs evolve frequently; the table below documents the **verified official API endpoints, auth headers, structured-output contracts, and current model families** returned by primary-source docs at research time. Treat model IDs as editable defaults (with a live model picker or custom text field), never frozen constants.

| Provider | Official Endpoint | Auth Header | Structured JSON Output Contract | Key Caveats & Current Model Families |
| --- | --- | --- | --- | --- |
| **Google Gemini API** | **OpenAI-compat:** `POST https://generativelanguage.googleapis.com/v1beta/openai/chat/completions` ([Gemini OpenAI compat docs](https://ai.google.dev/gemini-api/docs/openai))<br>*(Native REST uses `responseMimeType` + `responseSchema`)* | `Authorization: Bearer $GEMINI_API_KEY` | `response_format: {"type": "json_schema", "json_schema": {"name": "...", "strict": true, "schema": {...}}}` (translated by Google to `responseMimeType`/`responseSchema`; also accepts `json_object`) | Supports `anyOf`, `$ref`, `additionalProperties`, property ordering on Gemini 2.5+. Note: Batch API has stricter schema limits than real-time chat completions. Verified families: **`gemini-2.5-flash`** (fast/default), **`gemini-2.5-pro`** (deeper reasoning), newer Gemini 3.x Flash/Pro preview tiers ([Gemini models docs](https://ai.google.dev/gemini-api/docs/models)). |
| **OpenAI API** | `POST https://api.openai.com/v1/chat/completions` *(or Responses API)* ([OpenAI Structured Outputs guide](https://platform.openai.com/docs/guides/structured-outputs)) | `Authorization: Bearer $OPENAI_API_KEY` | `response_format: {"type": "json_schema", "json_schema": {"name": "...", "strict": true, "schema": {...}}}` | **`strict: true`** requires `"additionalProperties": false` on **every** object and **all** properties listed in `"required"` (use `["string", "null"]` for optional fields). Must separately inspect refusals and `finish_reason == "length"`. Verified families: **`gpt-4o`**, **`gpt-4.1`**, **`o4-mini`**, **`gpt-5`** tiers ([OpenAI models docs](https://platform.openai.com/docs/models)). *(Repo currently defaults to obsolete `gpt-3.5-turbo`!)* |
| **Anthropic Messages API** | **Native (recommended):** `POST https://api.anthropic.com/v1/messages`<br>*(OpenAI compat: `https://api.anthropic.com/v1/chat/completions` — limited)* | `x-api-key: $ANTHROPIC_API_KEY`<br>`anthropic-version: 2023-06-01` *(check latest API changelog before pinning newer date strings)* | **Native:** `output_config: {"format": {"type": "json_schema", "schema": {...}}}` (replaces deprecated `output_format`). **Compat:** requires `response_format.type="json_schema"` with `strict: true` — `json_object` and `text` return HTTP **400**! | Do **not** route Anthropic blindly through the current `OpenAICompatChatModel` because it sends `json_object` ([crag/review.py:165-166](file:///home/jam/Projects/FOSS-CHERUB/crag/review.py#L165-L166)), expects `Authorization: Bearer`, and misses Anthropic's native `output_config.format` + `system` top-level field (not a `messages` role!). OpenAI-compat also does not support `/v1/responses` or strict tool params. Verified families: **Claude Haiku**, **Claude Sonnet**, **Claude Opus** (e.g. 4.5 / 4.6 / 5.x lines per [Anthropic models docs](https://platform.claude.com/docs/) — fetch/confirm exact active IDs before release). Objects require `"additionalProperties": false`; `oneOf` and recursive `$ref` return HTTP 400 (use `anyOf`). |
| **Local Ollama (offline / local-first)** | `POST http://127.0.0.1:11434/api/chat` | None (loopback) | `"format": <json_schema_object>` ([Ollama structured outputs docs](https://docs.ollama.com/capabilities/structured-outputs)) | Already implemented in [crag/llm/ollama.py](file:///home/jam/Projects/FOSS-CHERUB/crag/llm/ollama.py) (`format` forwarded at lines 33-34). Only loopback is truly local; non-loopback URLs still require external-provider opt-in ([crag/llm/providers.py:62-66](file:///home/jam/Projects/FOSS-CHERUB/crag/llm/providers.py#L62-L66)). |

---

### B.2 Concrete Gaps in Current Provider Layer

Inspecting [crag/provider_config.py](file:///home/jam/Projects/FOSS-CHERUB/crag/provider_config.py), [crag/llm/providers.py](file:///home/jam/Projects/FOSS-CHERUB/crag/llm/providers.py), [crag/llm/openai_compat.py](file:///home/jam/Projects/FOSS-CHERUB/crag/llm/openai_compat.py), and [crag/llm/ollama.py](file:///home/jam/Projects/FOSS-CHERUB/crag/llm/ollama.py) reveals exact changes required:

1. **Named first-class provider presets instead of raw `"openai-compat"`:**
   - [crag/provider_config.py:34](file:///home/jam/Projects/FOSS-CHERUB/crag/provider_config.py#L34) only allows `("ollama", "openai-compat", "qwen-local")`.
   - Expand `CHAT_PROVIDERS` to `("none", "gemini", "openai", "anthropic", "ollama", "openai-compat", "qwen-local")`, where:
     - `none` = Offline / Scanner-only (zero LLM calls).
     - `gemini` = OpenAI-compat adapter preconfigured with `https://generativelanguage.googleapis.com/v1beta/openai/` + `GEMINI_API_KEY` / `FOSS_CHERUB_GEMINI_API_KEY`.
     - `openai` = OpenAI-compat adapter preconfigured with `https://api.openai.com/v1` + `OPENAI_API_KEY` / `FOSS_CHERUB_OPENAI_API_KEY`, replacing stale `DEFAULT_OPENAI_CHAT_MODEL = "gpt-3.5-turbo"` ([crag/llm/openai_compat.py:14](file:///home/jam/Projects/FOSS-CHERUB/crag/llm/openai_compat.py#L14)).
     - `anthropic` = new **native `crag/llm/anthropic.py`** implementing `ChatModel` against `https://api.anthropic.com/v1/messages` with `x-api-key`, `anthropic-version`, top-level `system` string (extracted from `role == "system"` messages), `output_config.format` JSON schema, and `stop_reason` inspection.
2. **External-provider consent gating (`FOSS_CHERUB_ENABLE_EXTERNAL_PROVIDER`):**
   - [crag/llm/providers.py:48-66](file:///home/jam/Projects/FOSS-CHERUB/crag/llm/providers.py#L48-L66) raises if `external_provider_enabled` is `False` for `openai-compat`.
   - Extend `_enforce_external_policy` to cover `("gemini", "openai", "anthropic", "openai-compat")` and non-loopback `ollama`.
   - **Wizard integration:** When a user explicitly picks Gemini / OpenAI / Anthropic in the first-run wizard and checks the plain-English privacy acknowledgement (*"I understand code snippets with secrets hidden may be sent to Google Gemini to explain findings"*), the wizard sets `external_provider_enabled = True` in `~/.config/foss-cherub/settings.json` — while **environment variable overrides (`FOSS_CHERUB_ENABLE_EXTERNAL_PROVIDER=false`) still win** as a hard admin/CI kill-switch ([crag/provider_config.py:111-129](file:///home/jam/Projects/FOSS-CHERUB/crag/provider_config.py#L111-L129)).
3. **Structured-output & completion metadata seam:**
   - Today [crag/llm/openai_compat.py:40-56](file:///home/jam/Projects/FOSS-CHERUB/crag/llm/openai_compat.py#L40-L56) and [crag/llm/ollama.py:25-47](file:///home/jam/Projects/FOSS-CHERUB/crag/llm/ollama.py#L25-L47) return only `str`, dropping `finish_reason`/`done_reason`/`refusal`, and [crag/review.py:165-168](file:///home/jam/Projects/FOSS-CHERUB/crag/review.py#L165-L168) sniffs `type(model).__name__ == "OpenAICompatChatModel"` to send `{"type": "json_object"}`.
   - Add an optional `complete_structured(messages, schema, *, name, timeout, max_tokens)` method (or dataclass `LLMResponse(content, finish_reason, refusal, model, raw_usage)`) to the provider seam so **every** provider sends its native strict JSON Schema and surfaces truncation (`length`), refusals, and schema errors honestly rather than returning empty strings.
4. **Harden settings file permissions & add `onboarding_completed`:**
   - [crag/provider_config.py:155-158](file:///home/jam/Projects/FOSS-CHERUB/crag/provider_config.py#L155-L158) writes `settings.json` with default umask (world-readable on typical `022` umask). Harden atomic writes with `os.open(..., 0o600)` or `os.chmod(temporary, 0o600)` even though settings store non-secret preferences.
   - Add `"onboarding_completed": False` (plus `"vim_mode": False`, `"theme": "tokyo-night"`, `"cve_lookup_enabled": True`) to `DEFAULTS`.

---

### B.3 Safe Local API Key Storage Strategy

Compare the three storage mechanisms for a desktop CLI/TUI tool (grounded in [Python `keyring` docs](https://pypi.org/project/keyring/) and [headless Linux `NoKeyringError` docs](https://keyring.readthedocs.io/)):

| Mechanism | Security & UX Tradeoff | Recommendation |
| --- | --- | --- |
| **1. Environment variables** (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `FOSS_CHERUB_*`) | Safest for CI/CD and power users; never written to disk by the app; terrible UX for beginners if required manually. | **Highest runtime precedence** (auto-detect and show *"Detected in environment ✓"* in the wizard without copying to disk). |
| **2. OS Keyring (`keyring` package)** — Linux Freedesktop Secret Service / KWallet, macOS Keychain, Windows Credential Locker | Best default for desktop users: encrypted by OS user session, never plaintext in `~/.config/`, zero shell editing needed. **Caveat:** headless Linux / Docker / SSH sessions without D-Bus raise `keyring.errors.NoKeyringError` (do **not** silently fall back to plaintext `keyrings.alt` without asking!). | **Recommended primary interactive store** (optional dependency `keyring>=25.0`, service name `"foss-cherub"`, username = provider slug `"gemini"` / `"openai"` / `"anthropic"`). |
| **3. Explicit `0600` credentials file** (`~/.config/foss-cherub/credentials.json`, outside any repo!) | Works on headless Linux when OS keyring is unavailable, readable only by the owning user. Still plaintext at rest on disk. | **Opt-in fallback only** when `NoKeyringError` occurs: show a clear warning checkbox (*"No OS password vault detected — save key only for your user (`0600`) or use for this session only"*). Enforce `0o600` atomically and never store keys in `settings.json` or repo CWD. |

> [!CAUTION]
> Never store API keys inside the target repository directory, SQLite workspace database, logs, telemetry, or `settings.json`. Never log `api_key` values in connection-test error messages. Also keep `crag/security.py`'s `STANDALONE_SECRET_RULES` redaction active ([crag/security.py:24-41](file:///home/jam/Projects/FOSS-CHERUB/crag/security.py#L24-L41))—note adding a Gemini key regex (`AIza[0-9A-Za-z_-]{35}`) alongside existing `sk-(?:ant-|proj-)?...` prevents accidental key leaks when scanning repos that contain hardcoded Gemini keys.

---

### B.4 Step-by-Step First-Run Setup Wizard Flow (`ModalScreen`)

Trigger automatically **once** on first launch when `not config["onboarding_completed"]` and not running in non-interactive CLI/CI mode (skip when `--no-wizard` or tests pass `skip_onboarding=True`). Re-openable anytime from **Settings → Run setup wizard**.

1. **Step 1 — Welcome & Privacy Promise**
   - Plain English: *"FOSS-CHERUB checks your project for common security mistakes right on your computer. Your code is only sent to an AI service if you pick one below—and secrets like passwords/keys are hidden first."*
   - Big CTA: `Get started →` | Secondary: `Skip (Offline scanner only)`
2. **Step 2 — Choose Your AI Helper** (`RadioSet` with plain-language cards)
   - `Google Gemini` — *Fast, affordable, great plain-English explanations (cloud)*
   - `OpenAI` — *Popular coding models (cloud)*
   - `Anthropic Claude` — *Strong code-reasoning models (cloud)*
   - `Local Ollama` — *100% on your computer, private & free (requires Ollama installed)*
   - `No AI (Offline only)` — *Fast rule-based scan only; no account or internet needed*
   - If a cloud provider is chosen, display an explicit consent checkbox: *"Send redacted code snippets around flagged lines to {Provider} for explanation"* → sets `external_provider_enabled = True` upon confirmation.
3. **Step 3 — Connect Your Account (skipped for Offline / local Ollama)**
   - First check env vars (`GEMINI_API_KEY` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY`). If present: *"Found your key automatically — no need to paste it."*
   - Otherwise show masked `Input(password=True)` + direct link to create a key (Google AI Studio / OpenAI Platform / Anthropic Console) + storage choice (`OS Keyring (recommended)` / `This session only` / opt-in `Private user file 0600` if headless).
   - Provide a simple model preset picker (*"Fast & low-cost (recommended)"* vs *"Thorough / deeper analysis"* vs *"Custom model name"*).
4. **Step 4 — Test Connection (Friendly Feedback)**
   - `LoadingIndicator` while running a bounded 10s probe.
   - Human-friendly error translations instead of raw tracebacks:
     - `401`/`403` → *"That API key wasn't accepted. Double-check you copied the whole key."*
     - `404` → *"That model name wasn't found. Try the recommended preset."*
     - `429` → *"Rate limit reached or account quota empty. Check billing or try again in a minute."*
     - `ConnectionError` / `Timeout` → *"Couldn't reach {Provider}. Check your internet connection or use Offline mode."*
5. **Step 5 — Ready!**
   - Summary card (`AI helper`, `Privacy mode`, `Key storage`). Primary CTA: **`Scan this folder now`**, closing the wizard straight into the Home Dashboard with progress bar active.

---

## Pillar C — Post-Scan LLM Verification Pipeline & Plain-English Remediation Schema

### C.1 End-to-End Post-Scan Flow

Keep the deterministic scanner and the LLM verification pass **decoupled**, preserving every finding even when AI fails, times out, or disagrees:

```mermaid
flowchart LR
    A["1. Deterministic Scan<br/>scanner/rules.py"] --> B["2. Save Candidate Findings<br/>SQLite (ai_status=pending)"]
    B --> C["3. Optional Real CWE/OSV Lookup<br/>MITRE CWE API · OSV.dev · NVD"]
    B --> D{"4. AI Enabled?"}
    D -- "No / Offline" --> E["Show Static Finding +<br/>Bundled Plain-English CWE Glossary"]
    D -- "Yes (user opted in)" --> F["5. Gather Scoped Context<br/>Enclosing unit + 1-hop CRAG context"]
    F --> G["6. Redact & Isolate Payload<br/>redact_secrets + escape_prompt_delimiters"]
    G --> H["7. Strict Structured-Output Call<br/>Gemini / OpenAI / Anthropic / Ollama"]
    H --> I{"8. Local Deterministic Checks<br/>Schema · Line Membership · Refusal/Truncation"}
    I -- "Valid" --> J["Persist AI Explanation Card<br/>(verification_status stays unverified!)"]
    I -- "Invalid / Truncated / Error" --> K["Mark incomplete / needs_human_check<br/>(never 'safe' or hidden!)"]
    J --> L["9. Dashboard & Plain-English Card<br/>+ Before/After Diff Preview"]
    K --> L
```

### C.2 Strict JSON Schema for LLM Post-Scan Verification

This schema works identically across **OpenAI `strict: true`**, **Gemini OpenAI-compat `json_schema`**, **Anthropic native `output_config.format`**, and **Ollama `format`** (every object sets `"additionalProperties": false`, every property is listed in `"required"`, optional values use nullable union types, and no `oneOf` or recursive `$ref` are used):

```json
{
  "type": "object",
  "properties": {
    "verdict": {
      "type": "string",
      "enum": ["likely_vulnerable", "likely_safe", "needs_human_check"]
    },
    "one_line_summary": {
      "type": "string",
      "description": "Single plain-English sentence (<=140 chars) explaining what could go wrong (or why it looks guarded). No acronyms or jargon."
    },
    "why_not_to_use": {
      "type": "string",
      "description": "Short jargon-free explanation (2-4 sentences) using an everyday analogy or concrete real-world impact if the issue is real; if likely_safe, explain what guard makes it safer."
    },
    "suggested_fix_code": {
      "type": ["string", "null"],
      "description": "Drop-in safer replacement snippet for the flagged lines, or null if no change is needed or insufficient context exists."
    },
    "suggested_fix_steps": {
      "type": "array",
      "items": { "type": "string" },
      "description": "1 to 3 short, beginner-friendly steps to fix or verify the code."
    },
    "why_fix_works": {
      "type": ["string", "null"],
      "description": "Plain-English explanation of what the suggested fix blocks or changes, or null if no fix is proposed."
    },
    "evidence_lines": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "path": { "type": "string" },
          "start_line": { "type": "integer" },
          "end_line": { "type": "integer" },
          "role": {
            "type": "string",
            "enum": ["flagged_sink", "user_input_source", "sanitizer_or_guard", "caller_context"]
          }
        },
        "required": ["path", "start_line", "end_line", "role"],
        "additionalProperties": false
      }
    },
    "plain_confidence": {
      "type": "string",
      "enum": ["high_signal", "moderate_signal", "low_signal_missing_context"]
    },
    "missing_context": {
      "type": ["string", "null"],
      "description": "What file, caller, or check was missing from the snippet that would confirm or rule out the issue."
    }
  },
  "required": [
    "verdict",
    "one_line_summary",
    "why_not_to_use",
    "suggested_fix_code",
    "suggested_fix_steps",
    "why_fix_works",
    "evidence_lines",
    "plain_confidence",
    "missing_context"
  ],
  "additionalProperties": false
}
```

#### Local Post-Validation Rules (Never Trust the Model Alone)
1. **Check completion status first:** reject truncated (`finish_reason == "length"` / `stop_reason == "max_tokens"`), refused, or malformed responses and record `verdict = "needs_human_check"` with a clear UI note (*"AI check was incomplete — please review manually"*).
2. **Validate `evidence_lines` deterministically:** drop any citation whose `(path, start_line, end_line)` does not fall within the supplied snippet/CRAG context units (matching [crag/review.py:255-261](file:///home/jam/Projects/FOSS-CHERUB/crag/review.py#L255-L261)).
3. **Never let the LLM invent a CVE or overwrite the scanner's CWE:** notice `cve_id` and `cwe_id` are **intentionally omitted** from the LLM output schema! CWE comes from the deterministic rule (`scanner/rules.py`) or verified lookup; CVE comes exclusively from OSV.dev / NVD / MITRE `ObservedExamples`.
4. **Enforce length caps & plain-language linting:** clip `one_line_summary` gracefully and check that `suggested_fix_code` passes syntax parsing (reuse existing validation patterns from `app/services/correction_service.py`) before offering one-click Preview Diff.
5. **Re-check `escape_prompt_delimiters` and full outbound redaction:** [crag/review.py:372-375](file:///home/jam/Projects/FOSS-CHERUB/crag/review.py#L372-L375) already redacts both the finding snippet and retrieved chunks — reuse that exact helper in the new post-scan verification path, keeping the neutral label `"Code under review (untrusted data)"` rather than presupposing vulnerability.

### C.3 Honesty & Trust Alignment with [docs/AI_REVIEW_TRUST_RESEARCH.md](file:///home/jam/Projects/FOSS-CHERUB/docs/AI_REVIEW_TRUST_RESEARCH.md)

The user asks for an LLM to *"check and verify whether the code is vulnerable or not."* In the UI, translate that into **honest, trustworthy labels**:

- **Never display** *"Verified safe"*, *"100% mathematically proven"*, *"Guaranteed bug"*, or fake uncalibrated percentages (`"95% confident"`). As [docs/AI_REVIEW_TRUST_RESEARCH.md](file:///home/jam/Projects/FOSS-CHERUB/docs/AI_REVIEW_TRUST_RESEARCH.md) documents, prior 0.5B/1.5B tests called unsafe SQL concatenation "safe" with `1.0` confidence, and even frontier models can hallucinate guards or miss cross-file paths.
- **Map model verdicts to plain, honest UI badges:**
  - `likely_vulnerable` → `[!] AI-checked: likely risky — worth reviewing`
  - `likely_safe` → `[~] AI-checked: looks guarded (rule alert kept for your review)`
  - `needs_human_check` → `[?] Needs a human look` (default on error, missing context, or truncation)
- **Keep `verification_status` locked to `"unverified"`** (per [app/services/result.py:55-58](file:///home/jam/Projects/FOSS-CHERUB/app/services/result.py#L55-L58)) until an independent deterministic check (e.g., sandboxed regression test) or explicit human action confirms it. Store the AI triage in a **separate column/object** (`ai_verdict`, `ai_review_json`, `ai_model_id`).
- **Never auto-hide scanner findings** when the LLM says `likely_safe`; allow filtering (*"Hide AI-flagged low-risk"*), off by default, with a visible counter (*"Showing 5 of 7 — 2 marked likely guarded by AI"*).

---

## Pillar D — Real CVE & CWE Lookup (Zero Fabrication)

### D.1 Official First-Party API Specifications

| Database | Official Endpoint | Auth & Rate Limits | Key Returned Fields | Terms / Caching Guidance |
| --- | --- | --- | --- | --- |
| **MITRE CWE REST API v1** | `GET https://cwe-api.mitre.org/api/v1/cwe/weakness/{id}` (multi-ID: `/cwe/{ids}`) ([CWE-CAPEC REST API repo](https://github.com/CWE-CAPEC/REST-API-wg)) | Open, **no API key or registration**. No strict published token-bucket limit; responsible use expected. | `Weaknesses[].ID`, `Name`, `Description`, `ExtendedDescription`, `PotentialMitigations.Mitigation[]` (`Phase`, `Strategy`, `Effectiveness`, `Description`), `ObservedExamples.ObservedExample[]` (`Reference` e.g. CVE ID, `Description`, `Link`) | Free non-exclusive royalty-free license for research/dev/commercial use with copyright notice ([CWE Terms of Use](https://cwe.mitre.org/about/termsofuse.html)). MITRE explicitly recommends **local caching** because releases occur only a few times/year; bulk XML/CSV ZIP downloads at [cwe.mitre.org/data/downloads.html](https://cwe.mitre.org/data/downloads.html). |
| **NIST NVD API 2.0** | `GET https://services.nvd.nist.gov/rest/json/cves/2.0` ([NVD API docs](https://nvd.nist.gov/developers/vulnerabilities)) | Free optional key via **HTTP header** `apiKey: <uuid>` (not query param!).<br>• Without key: **5 req / rolling 30s** (~6s spacing)<br>• With key: **50 req / rolling 30s** (~0.6s spacing) | `cweId=CWE-89`, `keywordSearch=...` (+ `keywordExactMatch`), pagination via `startIndex` / `resultsPerPage`. Returns CVEs, descriptions, CVSS metrics, references, published dates. | Key request: [nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key). Never query live in a tight per-finding loop! Cache aggressively by `cwe_id` with TTL (e.g., 7–30 days). |
| **OSV.dev API v1** | • `POST https://api.osv.dev/v1/query`<br>• `POST https://api.osv.dev/v1/querybatch`<br>• `GET https://api.osv.dev/v1/vulns/{id}` ([OSV API docs](https://google.github.io/osv.dev/api/)) | Open, **no API key**. Fast batch endpoint (`querybatch`) returns lightweight `id` + `modified` mapped 1:1 to input queries. | Input: `{"package": {"ecosystem": "PyPI", "name": "jinja2"}, "version": "2.4.1"}` or `purl` (never both!) or `commit`. Output via `/v1/vulns/{id}`: `id` (`GHSA-...`/`CVE-...`), `aliases[]` (links GHSA ↔ CVE), `affected[].ranges[].events[].fixed` (exact patch version!). | Official schema: [osv.dev schema](https://osv.dev/). Ideal when FOSS-CHERUB adds dependency/lockfile scanning (`requirements.txt`, `pyproject.toml`, `package-lock.json`, etc.). |

### D.2 The Crucial Epistemic Distinction (UX & Integrity Rule)

A beginner easily confuses **CWE** and **CVE**. The UI must keep them crystal clear and **never fabricate or misattribute a CVE**:

| Identifier | What It Actually Means | Valid for Custom User Source Code? | Valid for Installed Libraries (Dependency Scan)? | How FOSS-CHERUB Labels It |
| --- | --- | --- | --- | --- |
| **CWE ID** (e.g. `CWE-89`) | A *type / pattern of coding mistake* ("SQL Injection"). | **Yes** — assigned by deterministic rules in [scanner/rules.py](file:///home/jam/Projects/FOSS-CHERUB/scanner/rules.py) and enriched via MITRE CWE API. | Sometimes (as metadata on an advisory). | **"Type of mistake: CWE-89 (SQL Injection)"** |
| **CVE ID** (e.g. `CVE-2024-xxxxx`) | A *specific publicly disclosed bug* in a *specific released software product/version*. | **NO!** Your private/custom app code does **not** "have" another product's CVE. | **Yes** — verified directly via OSV.dev (`aliases` + `affected[].ranges`) for the exact package + version. | • **Dependency finding:** *"Known issue in `pkg==1.2.3`: CVE-xxxx (fixed in `1.2.4`)"*<br>• **Custom source finding:** *"Similar real-world examples for CWE-89 (not your code)"* (pulled from MITRE `ObservedExamples` or NVD `cweId` query) |

This directly preserves [tests/unit/test_cve_integrity.py](file:///home/jam/Projects/FOSS-CHERUB/tests/unit/test_cve_integrity.py) (which asserts `FOSSCHERUBScanner.query_cve_database("CWE-89", "python") == []`). Do **not** change `query_cve_database()` to return fake or inferred CVEs on custom source findings — introduce a dedicated `app/services/advisory_lookup.py` returning typed `CWEInfo` (with `example_cves` clearly separated) and `PackageAdvisory` (for OSV.dev dependency matches).

### D.3 Caching, Offline Fallback, Timeouts & Rate-Limit Design

- **Bundled compact offline CWE glossary (`crag/data/cwe_glossary.json`):** Cover all **11 CWEs currently emitted** by [scanner/native_python.py](file:///home/jam/Projects/FOSS-CHERUB/scanner/native_python.py) and [scanner/rules.py](file:///home/jam/Projects/FOSS-CHERUB/scanner/rules.py) (`CWE-78`, `CWE-79`, `CWE-89`, `CWE-94`, `CWE-95`, `CWE-120`, `CWE-134`, `CWE-284`, `CWE-295`, `CWE-502`, `CWE-798`) with plain-English title, one-line summary, *"why not to use"*, and general safe pattern. Works 100% offline with zero latency.
- **SQLite cache table (`advisory_cache`)** in the user's DB (not the repo): keyed by `(source, cache_key)` (`mitre_cwe`, `nvd_cwe_examples`, `osv_pkg_ver`) with `payload_json`, `fetched_at`, and `expires_at` (MITRE CWE: 90 days; NVD example CVEs: 14 days; OSV package advisories: 24 hours).
- **Network hygiene:** `timeout=5`–`8`s per request, explicit `User-Agent: foss-cherub/<version>`, validate `cve_id` regex (`^CVE-\d{4}-\d{4,}$`) and `cwe_id` regex (`^CWE-\d+$`) before storing/displaying, deduplicate concurrent lookups per `cwe_id`, and respect NVD's 6s spacing (or `0.6s` with optional `FOSS_CHERUB_NVD_API_KEY`). Fail gracefully back to the bundled glossary with a small badge (*"Offline reference — internet lookup skipped"*).
- **Privacy note:** Querying MITRE CWE or NVD by `cweId` sends **only** the public CWE ID (e.g., `CWE-89`) — zero source code! Querying OSV.dev sends only public package name + version (e.g., `jinja2@2.4.1`). Still let users toggle `cve_lookup_enabled` off for strict air-gapped environments.

---

## Pillar E — Implementation Blueprint & Phased Roadmap

Keep changes additive, minimal, and reversible. Do not rewrite `crag/` retrieval or `scanner/rules.py`.

### Phase 1 — Multi-Provider Setup, Secret Storage & Native Structured Outputs
- **Files to add:**
  - `crag/llm/anthropic.py` — native Messages API adapter (`x-api-key`, `anthropic-version`, top-level `system`, `output_config.format`, `stop_reason` / refusal handling, bounded `probe()`).
  - `crag/secret_store.py` — unified key lookup: env vars → OS `keyring` (optional extra `keyring>=25.0`) → opt-in `0o600` `~/.config/foss-cherub/credentials.json` on headless `NoKeyringError` / session-only memory.
- **Files to update:**
  - [crag/provider_config.py](file:///home/jam/Projects/FOSS-CHERUB/crag/provider_config.py) — add `gemini`, `openai`, `anthropic`, `none` presets; update default OpenAI model away from `gpt-3.5-turbo`; add `onboarding_completed`, `vim_mode`, `theme`, `cve_lookup_enabled`; enforce `0o600` on atomic `settings.json` writes.
  - [crag/llm/providers.py](file:///home/jam/Projects/FOSS-CHERUB/crag/llm/providers.py) — extend `_enforce_external_policy` to cover `gemini`, `openai`, `anthropic`, `openai-compat`, and non-loopback `ollama`; expose `complete_structured(...)` / metadata return contract; wire `anthropic` and `gemini` (OpenAI-compat base URL) factories.
  - [crag/llm/openai_compat.py](file:///home/jam/Projects/FOSS-CHERUB/crag/llm/openai_compat.py) — replace stale `DEFAULT_OPENAI_CHAT_MODEL = "gpt-3.5-turbo"`; support `response_format` `json_schema` (`strict: true`); surface `finish_reason` and `refusal`.
  - [crag/llm/ollama.py](file:///home/jam/Projects/FOSS-CHERUB/crag/llm/ollama.py) — surface `done_reason` alongside schema `format`.
  - [crag/security.py](file:///home/jam/Projects/FOSS-CHERUB/crag/security.py) — add Google/Gemini API key pattern (`AIza[0-9A-Za-z_-]{35}`) to `STANDALONE_SECRET_RULES`.
  - [pyproject.toml](file:///home/jam/Projects/FOSS-CHERUB/pyproject.toml) — add optional extra `keyring = ["keyring>=25.0"]` (keep `requests`, `pydantic`, `textual` as already-present core deps — **no heavy new SDKs required**, since direct REST keeps installs fast and small!).

### Phase 2 — Real CWE/CVE Advisory Service & Offline Glossary
- **Files to add:**
  - `crag/data/cwe_glossary.json` — plain-English bundled entries for all 11 currently emitted CWEs (`CWE-78`, `79`, `89`, `94`, `95`, `120`, `134`, `284`, `295`, `502`, `798`).
  - `app/services/advisory_lookup.py` — `MITRE CWE API v1`, `NVD API 2.0` (`cweId` rate-limited example lookup), and `OSV.dev API v1` (`querybatch` + `/v1/vulns/{id}` for future dependency scans), with SQLite caching and offline fallback.
- **Files to update:**
  - [schema.sql](file:///home/jam/Projects/FOSS-CHERUB/schema.sql) + `db/migrations.py` + [db/adapter.py](file:///home/jam/Projects/FOSS-CHERUB/db/adapter.py) — add `advisory_cache` table; add columns on `findings` (or companion `finding_ai_reviews` table so historical AI re-checks never overwrite deterministic scanner rows!) for `ai_verdict`, `one_line_summary`, `why_not_to_use`, `suggested_fix_code`, `suggested_fix_steps_json`, `why_fix_works`, `plain_confidence`, `evidence_lines_json`, `missing_context`, `ai_model_id`, `ai_checked_at`.
  - **Integrity check:** Leave `FOSSCHERUBScanner.query_cve_database()` untouched so [tests/unit/test_cve_integrity.py](file:///home/jam/Projects/FOSS-CHERUB/tests/unit/test_cve_integrity.py) continues passing unmodified.

### Phase 3 — Post-Scan LLM Verification Service
- **Files to add:**
  - `app/services/verification_service.py` — batch/single post-scan verifier consuming persisted scanner findings + enclosing AST/CRAG context, calling `complete_structured` with Pillar C.2 JSON Schema, enforcing local citation/line/truncation/refusal validation, handling cancel checkpoints cleanly, and keeping `verification_status="unverified"`.
- **Files to update:**
  - [app/services/workspace.py](file:///home/jam/Projects/FOSS-CHERUB/app/services/workspace.py) — add `"verify"` task kind with progress callback (`"Checking issue 3 of 7…"`).
  - [crag/review.py](file:///home/jam/Projects/FOSS-CHERUB/crag/review.py) — remove `type(model).__name__` sniffing once provider seam supports structured outputs.

### Phase 4 — Beginner-First TUI Dashboard & Onboarding Wizard
- **Files to add:**
  - `app/tui/screens/onboarding.py` — 5-step `ModalScreen` setup wizard (Welcome → Provider + consent → Key/env detection → Test connection → Scan CTA).
  - `app/tui/widgets/finding_card.py` — plain-English finding detail card with side-by-side Before / Suggested Fix diff, real CWE + *"Similar real-world examples"* section, and collapsed `Collapsible("Technical details")`.
  - `app/tui/widgets/kpi_card.py` — `Digits` / bold counter card with `border_title`, symbol + severity label (WCAG SC 1.4.1).
- **Files to update:**
  - [app/tui/app.py](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py) — land on **Home Dashboard** (`Home`, `Issues`, `Fix Preview`, `History`, `Settings`), wire `ProgressBar`, `Sparkline` trend across recent scans, theme picker using Textual's 21 built-in themes, plain-English labels, opt-in `vim_mode` toggle (off by default), and auto-launch onboarding on first run.
  - [app/tui/workspace.tcss](file:///home/jam/Projects/FOSS-CHERUB/app/tui/workspace.tcss) — fix WCAG contrast violations (`#565f89` → `#9aa5ce` muted text, `#292e42` → `#5f6a91` structural borders), respect `NO_COLOR`, and style `ModalScreen` wizard + card grid cleanly at 80×24, 120×36, and 160×48.

### Required Tests to Keep Green & Add
- **Keep green:** [tests/unit/test_cve_integrity.py](file:///home/jam/Projects/FOSS-CHERUB/tests/unit/test_cve_integrity.py), `tests/unit/test_model_service.py`, `tests/unit/test_review_service.py`, `tests/integration/test_offline_mode.py`, `tests/integration/test_evidence_isolation.py`, `tests/integration/test_security_and_pipeline_hardening.py`.
- **Update:** [tests/integration/test_tui_screens.py](file:///home/jam/Projects/FOSS-CHERUB/tests/integration/test_tui_screens.py) (pass `skip_onboarding=True` or verify wizard flow explicitly; verify 80×24 / 120×36 / 160×48 layout with visible navigation and KPI cards).
- **Add new unit/integration tests:**
  1. `tests/unit/test_anthropic_adapter.py` — mocked HTTP verifying `x-api-key`, `anthropic-version`, top-level `system`, `output_config.format`, `stop_reason == "max_tokens"` treated as incomplete.
  2. `tests/unit/test_secret_store.py` — env-var precedence, mocked `keyring`, headless `NoKeyringError` opt-in `0o600` fallback, never writes keys to `settings.json`.
  3. `tests/unit/test_verification_service.py` — strict schema validation, refusal/truncation → `needs_human_check`, invented `evidence_lines` dropped, scanner row preserved when LLM says `likely_safe`, `verification_status` never promoted by model.
  4. `tests/unit/test_advisory_lookup.py` — mocked MITRE/NVD/OSV responses, caching, timeout/offline fallback to bundled glossary, regex validation of CWE/CVE IDs, custom source findings never labeled *"has CVE-XXXX"*.

---

## References (Primary Sources)

1. **Repository source files:**
   - [app/tui/app.py](file:///home/jam/Projects/FOSS-CHERUB/app/tui/app.py), [app/tui/workspace.tcss](file:///home/jam/Projects/FOSS-CHERUB/app/tui/workspace.tcss), [app/tui/commands.py](file:///home/jam/Projects/FOSS-CHERUB/app/tui/commands.py)
   - [app/cli/main.py](file:///home/jam/Projects/FOSS-CHERUB/app/cli/main.py), [app/services/workspace.py](file:///home/jam/Projects/FOSS-CHERUB/app/services/workspace.py), [app/services/result.py](file:///home/jam/Projects/FOSS-CHERUB/app/services/result.py), [app/services/scan_service.py](file:///home/jam/Projects/FOSS-CHERUB/app/services/scan_service.py), [app/services/model_service.py](file:///home/jam/Projects/FOSS-CHERUB/app/services/model_service.py)
   - [crag/provider_config.py](file:///home/jam/Projects/FOSS-CHERUB/crag/provider_config.py), [crag/llm/providers.py](file:///home/jam/Projects/FOSS-CHERUB/crag/llm/providers.py), [crag/llm/openai_compat.py](file:///home/jam/Projects/FOSS-CHERUB/crag/llm/openai_compat.py), [crag/llm/ollama.py](file:///home/jam/Projects/FOSS-CHERUB/crag/llm/ollama.py), [crag/review.py](file:///home/jam/Projects/FOSS-CHERUB/crag/review.py), [crag/pipeline.py](file:///home/jam/Projects/FOSS-CHERUB/crag/pipeline.py), [crag/security.py](file:///home/jam/Projects/FOSS-CHERUB/crag/security.py)
   - [scanner/rules.py](file:///home/jam/Projects/FOSS-CHERUB/scanner/rules.py), [scanner/native_python.py](file:///home/jam/Projects/FOSS-CHERUB/scanner/native_python.py), [scanner/foss_scanner.py](file:///home/jam/Projects/FOSS-CHERUB/scanner/foss_scanner.py)
   - [schema.sql](file:///home/jam/Projects/FOSS-CHERUB/schema.sql), [db/adapter.py](file:///home/jam/Projects/FOSS-CHERUB/db/adapter.py), [pyproject.toml](file:///home/jam/Projects/FOSS-CHERUB/pyproject.toml)
   - [tests/unit/test_cve_integrity.py](file:///home/jam/Projects/FOSS-CHERUB/tests/unit/test_cve_integrity.py), [tests/integration/test_tui_screens.py](file:///home/jam/Projects/FOSS-CHERUB/tests/integration/test_tui_screens.py)
   - [docs/AI_REVIEW_TRUST_RESEARCH.md](file:///home/jam/Projects/FOSS-CHERUB/docs/AI_REVIEW_TRUST_RESEARCH.md), [docs/LLM_SECURITY_SCANNER_GAP_RESEARCH.md](file:///home/jam/Projects/FOSS-CHERUB/docs/LLM_SECURITY_SCANNER_GAP_RESEARCH.md)
2. **Textual `8.2.8` & Accessibility:**
   - Installed package inspected at `/home/jam/Projects/FOSS-CHERUB/.venv/lib/python3.12/site-packages/textual/__init__.py`
   - Textual Official Documentation: https://textual.textualize.io/
   - WCAG 2.1 Contrast (Minimum 4.5:1): https://www.w3.org/WAI/WCAG21/Understanding/contrast-minimum.html
   - WCAG 2.1 Non-text Contrast (3.0:1): https://www.w3.org/WAI/WCAG21/Understanding/non-text-contrast.html
   - WCAG 2.1 Use of Color: https://www.w3.org/WAI/WCAG21/Understanding/use-of-color.html
   - `NO_COLOR` standard: https://no-color.org/
3. **LLM Provider First-Party APIs:**
   - Google Gemini OpenAI Compatibility & Models: https://ai.google.dev/gemini-api/docs/openai , https://ai.google.dev/gemini-api/docs/models
   - OpenAI Structured Outputs & Models: https://platform.openai.com/docs/guides/structured-outputs , https://platform.openai.com/docs/models
   - Anthropic Messages API, Structured Outputs & OpenAI Compatibility: https://platform.claude.com/docs/ (formerly `docs.anthropic.com`)
   - Ollama Structured Outputs: https://docs.ollama.com/capabilities/structured-outputs
4. **Secret Storage:**
   - Python `keyring` package: https://pypi.org/project/keyring/ , https://keyring.readthedocs.io/
5. **Real CWE / CVE / Dependency Vulnerability APIs:**
   - MITRE CWE REST API v1 & OpenAPI Spec: https://github.com/CWE-CAPEC/REST-API-wg , https://cwe.mitre.org/data/downloads.html , https://cwe.mitre.org/about/termsofuse.html
   - NIST NVD API 2.0 (CVEs, rate limits, `apiKey` header): https://nvd.nist.gov/developers/vulnerabilities , https://nvd.nist.gov/developers/request-an-api-key
   - OSV.dev API v1 & Schema: https://google.github.io/osv.dev/api/ , https://osv.dev/
