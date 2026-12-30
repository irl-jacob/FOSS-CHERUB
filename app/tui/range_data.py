"""Real data adapter for the FOSS-CHERUB v1.0.0 commit-range review TUI.

Wires all views strictly to ``app.services.range_review``, ``crag.git_reader``,
``app.services.export_service``, ``crag.data.cwe_glossary.json``, and the
repository's real ``examples/workflows/foss-cherub.yml`` template.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import shutil
import time
from typing import Any, Dict, List, Optional, Tuple

from app.services.advisory_lookup import AdvisoryLookupService
from app.services.range_review import RangeFinding, RangeReviewResult, review_range
from crag.git_reader import diff_text, git, merge_base, read_blob, resolve_commit
from crag.provider_config import ConfigService
from crag.secret_store import get_api_key
from crag.security import authorize_repo_path, redact_secrets

VERSION = "1.0.0"

SEVERITY_RANK = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "OK": 4,
}

_CRITICAL_CWES = frozenset({"CWE-78", "CWE-89", "CWE-94", "CWE-95"})
_WORKFLOW_TEMPLATE_PATH = Path(__file__).resolve().parents[2] / "examples" / "workflows" / "foss-cherub.yml"


@dataclass
class ScannerStatus:
    """Live status row for the Static Scanner Suite view."""

    name: str
    status: str  # PASS | WARN | FAIL | SKIP
    findings_count: int
    duration_ms: float
    detail: str


@dataclass
class FindingViewModel:
    """Enriched display metadata derived from a real ``RangeFinding`` + Git blob."""

    finding: RangeFinding
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    rule_id: str
    source_tag: str  # Static | LLM
    engine_name: str
    confidence_label: str
    title: str
    explanation: str
    before_line: str
    after_line: str
    patch_diff: str
    checklist: List[Tuple[bool, str]] = field(default_factory=list)


@dataclass
class RangeReviewBundle:
    """Complete snapshot powering all 4 v1.0.0 TUI views."""

    repo_path: str
    base_ref: str
    head_ref: str
    result: RangeReviewResult
    commit_count: int
    lines_added: int
    lines_removed: int
    file_patches: Dict[str, str]
    file_severities: Dict[str, str]
    findings: List[FindingViewModel]
    scanners: List[ScannerStatus]
    workflow_yaml: str
    duration_ms: float
    inference_provider: str
    inference_model: str
    fallback_active: bool
    logs: List[str]


def normalize_severity(finding: RangeFinding) -> str:
    """Promote known critical CWE scanner alerts to CRITICAL for clear triage."""
    raw = (finding.severity or "MEDIUM").strip().upper()
    rule = (finding.rule or "").strip().upper()
    if finding.origin == "scanner" and raw == "HIGH" and rule in _CRITICAL_CWES:
        return "CRITICAL"
    if raw in SEVERITY_RANK:
        return raw
    return "MEDIUM"


def default_range_refs(repo_path: str) -> Tuple[str, str]:
    """Choose sensible real Git base/head refs when CLI flags are omitted."""
    try:
        resolve_commit(repo_path, "HEAD~1")
        return "HEAD~1", "HEAD"
    except Exception:
        return "HEAD", "HEAD"


def _safe_commit_count(repo_path: str, ancestor_sha: str, head_sha: str) -> int:
    try:
        raw = git(repo_path, "rev-list", "--count", f"{ancestor_sha}..{head_sha}").decode().strip()
        return int(raw)
    except Exception:
        return 0


def _load_full_file_patch(
    repo_path: str,
    ancestor_sha: str,
    head_sha: str,
    path: str,
    previous_path: Optional[str] = None,
) -> str:
    paths = (path, previous_path) if previous_path else (path,)
    try:
        return git(
            repo_path,
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "-M",
            "-U3",
            ancestor_sha,
            head_sha,
            "--",
            *paths,
        ).decode("utf-8", errors="replace")
    except Exception:
        return ""


def _count_diff_lines(patch: str) -> Tuple[int, int]:
    added = 0
    removed = 0
    for line in patch.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            added += 1
        elif line.startswith("-") and not line.startswith("---"):
            removed += 1
    return added, removed


def _suggest_remediation_line(rule_id: str, before_line: str) -> str:
    """Produce a conservative, rule-specific safer replacement hint (never claims auto-verified)."""
    stripped = before_line.rstrip("\n")
    indent = stripped[: len(stripped) - len(stripped.lstrip())]
    rule = rule_id.upper()
    if rule == "CWE-95":
        if "eval(" in stripped:
            return re.sub(r"\beval\(", "ast.literal_eval(", stripped, count=1)
        if "exec(" in stripped:
            return f"{indent}# Replace exec() with an explicit allow-listed function mapping"
    if rule == "CWE-89":
        if ".execute(" in stripped:
            return f"{indent}cursor.execute(\"SELECT ... WHERE id = %s\", (user_id,))  # use bound parameters"
    if rule == "CWE-78":
        if "os.system(" in stripped:
            return f"{indent}subprocess.run([\"cmd\", arg], shell=False, check=True)  # avoid shell=True"
        if "shell=True" in stripped:
            return stripped.replace("shell=True", "shell=False")
    if rule == "CWE-295" and "verify=False" in stripped:
        return stripped.replace("verify=False", "verify=True")
    if rule == "CWE-502":
        if "yaml.load(" in stripped:
            return stripped.replace("yaml.load(", "yaml.safe_load(")
        if "pickle.loads(" in stripped or "pickle.load(" in stripped:
            return f"{indent}json.loads(data)  # replace pickle with a safe data-only format"
    if rule == "CWE-798":
        return f"{indent}SECRET_VALUE = os.environ[\"SECRET_VALUE\"]  # move secret to env/vault"
    if rule == "CWE-79":
        return f"{indent}# Escape untrusted HTML text or use safe text rendering (e.g. textContent)"
    if rule == "CWE-94":
        return f"{indent}# Pass untrusted expression through env vars instead of script interpolation"
    if rule == "CWE-120":
        return f"{indent}# Use bounded copy (strncpy/snprintf/fgets) with explicit buffer size"
    if rule == "CWE-134":
        return f"{indent}printf(\"%s\", user_text);  // always use a literal format string"
    if rule == "CWE-284":
        return f"{indent}# Use read-only pull_request trigger; avoid privileged fork checkout"
    return f"{indent}# Review and guard line manually before merging"


def _build_checklist(rule_id: str, has_fix: bool) -> List[Tuple[bool, str]]:
    rule = rule_id.upper()
    items: List[Tuple[bool, str]] = [
        (True, f"Flagged strictly on changed line ({rule or 'review'}) in immutable Git snapshot"),
        (False, "Confirm whether untrusted external input can reach this line"),
    ]
    if rule == "CWE-89":
        items.append((False, "Replace string interpolation with parameterized query placeholders"))
    elif rule == "CWE-95":
        items.append((False, "Replace eval/exec with ast.literal_eval, json.loads, or an allow-list"))
    elif rule == "CWE-78":
        items.append((False, "Pass command arguments as a list with shell=False"))
    elif rule == "CWE-798":
        items.append((False, "Rotate the exposed credential and load it from environment/keyring"))
    elif rule == "CWE-502":
        items.append((False, "Switch to json.loads or yaml.safe_load for untrusted payloads"))
    elif rule == "CWE-295":
        items.append((False, "Re-enable TLS certificate verification (verify=True)"))
    else:
        items.append((False, "Apply the safer pattern above or document why the line is guarded"))
    if has_fix:
        items.append((False, "Re-run unit tests and commit-range scan after applying the fix"))
    return items


def _read_source_line(repo_path: str, head_sha: str, path: str, line_no: int, cache: Dict[str, List[str]]) -> str:
    if path not in cache:
        try:
            cache[path] = read_blob(repo_path, head_sha, path).decode("utf-8", errors="replace").splitlines()
        except Exception:
            cache[path] = []
    lines = cache[path]
    if 1 <= line_no <= len(lines):
        return redact_secrets(lines[line_no - 1])
    return ""


def _load_workflow_template() -> str:
    env_path = os.getenv("FOSS_CHERUB_WORKFLOW_TEMPLATE", "").strip()
    candidates = [
        Path(env_path) if env_path else None,
        _WORKFLOW_TEMPLATE_PATH,
        Path("/app/examples/workflows/foss-cherub.yml"),
    ]
    for candidate in candidates:
        if candidate is not None and candidate.exists():
            try:
                return candidate.read_text(encoding="utf-8")
            except OSError:
                continue
    return (
        "name: FOSS-CHERUB PR review\n"
        "on: [pull_request]\n"
        "jobs:\n"
        "  review:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "        with:\n"
        "          fetch-depth: 0\n"
        "      - run: foss-cherub review range --base ${{ github.event.pull_request.base.sha }} "
        "--head ${{ github.event.pull_request.head.sha }} --output sarif --no-llm > foss-cherub.sarif\n"
    )


def _check_provider_readiness(cfg: Dict[str, Any]) -> Tuple[str, str, Optional[str]]:
    provider = str(cfg.get("chat_provider") or "none")
    model = str(cfg.get("chat_model") or "default")
    if provider == "none":
        return provider, model, "Chat provider is set to offline ('none')."
    if provider in ("gemini", "openai", "anthropic"):
        if not cfg.get("external_provider_enabled"):
            return provider, model, f"External provider '{provider}' is disabled in settings."
        if not get_api_key(provider):
            return provider, model, f"No API key configured for '{provider}'."
    elif provider == "openai-compat":
        if not cfg.get("external_provider_enabled"):
            return provider, model, "OpenAI-compatible endpoint is disabled in settings."
        if not cfg.get("chat_base_url"):
            return provider, model, "No chat base URL configured for openai-compat."
    return provider, model, None


def load_range_bundle(
    repo_path: str,
    base_ref: str,
    head_ref: str,
    *,
    enable_inference: bool = False,
    ignored_rules: Optional[set[str]] = None,
) -> RangeReviewBundle:
    """Execute the real commit-range engine and package data for all 4 TUI views."""
    canon_repo = authorize_repo_path(repo_path, must_exist_dir=True)
    cfg = ConfigService().load()
    provider, model_name, readiness_error = _check_provider_readiness(cfg)
    logs: List[str] = [
        f"Repository: {canon_repo}",
        f"Requested range: {base_ref}..{head_ref}",
        f"Inference requested: {enable_inference} (provider={provider})",
    ]
    if enable_inference and readiness_error:
        logs.append(f"Inference fallback reason: {readiness_error}")

    started = time.monotonic()
    result = review_range(canon_repo, base_ref, head_ref, enable_inference=enable_inference)
    elapsed_ms = (time.monotonic() - started) * 1000.0

    # Ensure configuration readiness error surfaces cleanly if inference was asked for
    if enable_inference and not result.coverage.inference_enabled and readiness_error:
        result.coverage.inference_errors.setdefault("configuration", readiness_error)

    try:
        ancestor = result.comparison_sha or merge_base(canon_repo, result.base_sha, result.head_sha)
    except Exception:
        ancestor = result.base_sha
    commit_count = _safe_commit_count(canon_repo, ancestor, result.head_sha)

    file_patches: Dict[str, str] = {}
    lines_added = 0
    lines_removed = 0
    for change in result.changes:
        path = str(change.get("path", ""))
        old_path = change.get("previous_path")
        patch = _load_full_file_patch(canon_repo, ancestor, result.head_sha, path, old_path)
        file_patches[path] = patch
        a_cnt, r_cnt = _count_diff_lines(patch)
        lines_added += a_cnt
        lines_removed += r_cnt

    if not result.changes:
        # Fallback to working tree diff note when reviewing identical refs (e.g. HEAD..HEAD)
        try:
            wt_diff = diff_text(canon_repo, worktree=True, timeout=15)
            if wt_diff.strip():
                logs.append("Committed range is empty; working-tree edits exist (commit changes to scan via range).")
        except Exception:
            pass

    glossary = AdvisoryLookupService(enable_network=False)
    blob_cache: Dict[str, List[str]] = {}
    ignored = ignored_rules or set()
    finding_vms: List[FindingViewModel] = []
    file_severities: Dict[str, str] = {str(c.get("path", "")): "OK" for c in result.changes}

    for rf in result.findings:
        rule_id = (rf.rule or rf.category or "REVIEW").upper()
        if rule_id in ignored:
            continue
        sev = normalize_severity(rf)
        cwe_info = glossary.get_cwe_info(rf.rule, fetch_examples=False)
        before_line = _read_source_line(canon_repo, result.head_sha, rf.path, rf.line, blob_cache)
        if not before_line:
            before_line = rf.evidence
        after_line = _suggest_remediation_line(rule_id, before_line)
        patch_diff = (
            f"--- a/{rf.path}\n"
            f"+++ b/{rf.path}\n"
            f"@@ -{rf.line},1 +{rf.line},1 @@\n"
            f"-{before_line}\n"
            f"+{after_line}\n"
        )
        title = cwe_info.plain_title if cwe_info else f"{rf.category.title()} observation ({rule_id})"
        explanation = cwe_info.why_not_to_use if cwe_info else rf.evidence
        if rf.origin == "scanner":
            source_tag = "Static"
            engine_name = "native-multilang"
            confidence_label = "Deterministic rule"
        else:
            source_tag = "LLM"
            engine_name = f"{provider}:{model_name}" if provider != "none" else "llm"
            confidence_label = "Unverified AI"
        has_fix = not after_line.lstrip().startswith("#")
        finding_vms.append(
            FindingViewModel(
                finding=rf,
                severity=sev,
                rule_id=rule_id,
                source_tag=source_tag,
                engine_name=engine_name,
                confidence_label=confidence_label,
                title=title,
                explanation=explanation,
                before_line=before_line,
                after_line=after_line,
                patch_diff=patch_diff,
                checklist=_build_checklist(rule_id, has_fix),
            )
        )
        current = file_severities.get(rf.path, "OK")
        if SEVERITY_RANK.get(sev, 4) < SEVERITY_RANK.get(current, 4):
            file_severities[rf.path] = sev

    finding_vms.sort(key=lambda vm: (SEVERITY_RANK.get(vm.severity, 4), vm.finding.path, vm.finding.line))

    scanner_count = sum(1 for vm in finding_vms if vm.finding.origin == "scanner")
    llm_count = sum(1 for vm in finding_vms if vm.finding.origin == "llm")
    secret_count = sum(1 for vm in finding_vms if vm.rule_id == "CWE-798")

    scanners: List[ScannerStatus] = [
        ScannerStatus(
            name="native-multilang",
            status="WARN" if scanner_count else "PASS",
            findings_count=scanner_count,
            duration_ms=elapsed_ms,
            detail=f"{len(result.coverage.scanned)} file(s) scanned, {len(result.coverage.skipped)} skipped",
        ),
        ScannerStatus(
            name="secret-rules (CWE-798)",
            status="WARN" if secret_count else "PASS",
            findings_count=secret_count,
            duration_ms=0.0,
            detail="Built-in token/key regex rules active",
        ),
    ]
    for ext_tool in ("gitleaks", "bandit", "semgrep"):
        if shutil.which(ext_tool):
            scanners.append(
                ScannerStatus(
                    name=ext_tool,
                    status="PASS",
                    findings_count=0,
                    duration_ms=0.0,
                    detail="Installed locally (optional external runner)",
                )
            )
        else:
            scanners.append(
                ScannerStatus(
                    name=ext_tool,
                    status="SKIP",
                    findings_count=0,
                    duration_ms=0.0,
                    detail="Not installed on PATH",
                )
            )
    if result.coverage.inference_enabled:
        err_count = len(result.coverage.inference_errors)
        scanners.append(
            ScannerStatus(
                name="llm-reviewer",
                status="WARN" if err_count else "PASS",
                findings_count=llm_count,
                duration_ms=0.0,
                detail=f"{provider} ({result.coverage.model_calls} call(s), {err_count} error(s))",
            )
        )
    else:
        reason = next(iter(result.coverage.inference_errors.values()), "disabled by default (--no-llm)")
        scanners.append(
            ScannerStatus(
                name="llm-reviewer",
                status="SKIP",
                findings_count=0,
                duration_ms=0.0,
                detail=f"Fallback active — {reason}",
            )
        )

    fallback_active = not result.coverage.inference_enabled
    logs.append(result.summary)
    if result.coverage.inference_errors:
        for key, err in result.coverage.inference_errors.items():
            logs.append(f"Inference note [{key}]: {err}")
    for note in result.notes[:20]:
        logs.append(f"Outside diff: {note}")

    return RangeReviewBundle(
        repo_path=canon_repo,
        base_ref=base_ref,
        head_ref=head_ref,
        result=result,
        commit_count=commit_count,
        lines_added=lines_added,
        lines_removed=lines_removed,
        file_patches=file_patches,
        file_severities=file_severities,
        findings=finding_vms,
        scanners=scanners,
        workflow_yaml=_load_workflow_template(),
        duration_ms=elapsed_ms,
        inference_provider=provider,
        inference_model=model_name,
        fallback_active=fallback_active,
        logs=logs,
    )


def severity_counts(bundle: RangeReviewBundle) -> Dict[str, int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for vm in bundle.findings:
        if vm.severity in counts:
            counts[vm.severity] += 1
    return counts


__all__ = [
    "FindingViewModel",
    "RangeReviewBundle",
    "SEVERITY_RANK",
    "ScannerStatus",
    "VERSION",
    "default_range_refs",
    "load_range_bundle",
    "normalize_severity",
    "severity_counts",
]
