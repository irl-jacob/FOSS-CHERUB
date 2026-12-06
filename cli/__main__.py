#!/usr/bin/env python3
"""FOSS-CHERUB CLI entry point.

Provides commands for scanning, indexing, and reviewing repositories.
All commands are local-first; no mandatory cloud infrastructure.
"""

import argparse
import asyncio
import json
import os
import sys
from typing import Optional

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crag.config import (
    API_HOST,
    API_PORT,
    AUTHORIZED_ROOTS,
    CHAT_PROVIDER,
    ENABLE_EXTERNAL_PROVIDER,
    EMBEDDING_MODEL_ID,
    EMBEDDING_PROVIDER,
    LOG_LEVEL,
    MODEL_PATH,
    TOKEN_BUDGET,
    WEB_SEARCH_ENABLED,
)
from crag.db import CRAGDatabase
from crag.indexing.coordinator import IndexingCoordinator
from crag.llm.providers import create_chat_model, create_embedding_model
from crag.pipeline import CRAGPipeline, _build_default_retrievers
from crag.review import Reviewer
from crag.security import is_authorized_root, redact_snippet, validate_path
import logging

logging.basicConfig(level=getattr(logging, LOG_LEVEL.upper(), logging.INFO))
logger = logging.getLogger(__name__)


def _get_pipeline(repo_path: str) -> CRAGPipeline:
    """Build a CRAG pipeline for a given repository path."""
    if not is_authorized_root(repo_path):
        print(f"❌ Repository path not authorized: {repo_path}")
        print(f"   Authorized roots: {AUTHORIZED_ROOTS}")
        sys.exit(1)

    ok, canon_path = validate_path(repo_path)
    if not ok:
        print(f"❌ Path validation failed: {canon_path}")
        sys.exit(1)

    db = CRAGDatabase()
    retrievers = _build_default_retrievers(db, canon_path)
    pipeline = CRAGPipeline(db=db, retrievers=retrievers, repo_path=canon_path)
    return pipeline


def cmd_index(args: argparse.Namespace) -> int:
    """Index a repository."""
    pipeline = _get_pipeline(args.repo_path)
    print(f"📥 Indexing repository: {args.repo_path}")
    print(f"   Snapshot type: {args.snapshot_type}")
    print(f"   Force full: {args.force_full}")

    try:
        stats = pipeline.index_repository(
            repo_path=args.repo_path,
            snapshot_type=args.snapshot_type,
            force_full=args.force_full,
        )
        print(f"✅ Indexing complete:")
        print(f"   Files indexed: {stats['files_indexed']}/{stats['files_total']}")
        print(f"   Files skipped: {stats['files_skipped']}")
        print(f"   Files deleted: {stats['files_deleted']}")
        print(f"   Units created: {stats['units_created']}")
        print(f"   Symbols created: {stats['symbols_created']}")
        print(f"   Imports created: {stats['imports_created']}")
        print(f"   Calls created: {stats['calls_created']}")
        print(f"   FTS rows: {stats['fts_rows']}")
        return 0
    except Exception as e:
        logger.exception("Indexing failed")
        print(f"❌ Indexing failed: {e}")
        return 1


def cmd_scan(args: argparse.Namespace) -> int:
    """Scan a repository (Semgrep + AST + taint)."""
    pipeline = _get_pipeline(args.repo_path)
    print(f"🔍 Scanning repository: {args.repo_path}")

    scanner = pipeline.db  # CRAGDatabase wraps db_adapter
    # Use the scanner from the pipeline if available
    try:
        from scanner.foss_scanner import FOSSCHERUBScanner

        model_path = args.model_path or MODEL_PATH
        if not model_path or not os.path.isdir(model_path):
            print(
                "⚠️  No model path provided. Set FOSS_CHERUB_MODEL_PATH or use --model-path."
            )
            return 1
        scanner_instance = FOSSCHERUBScanner(None, model_path)
        import pandas as pd

        df: pd.DataFrame = scanner_instance.scan_path(args.repo_path)
        findings = df.to_dict("records") if not df.empty else []

        print(f"✅ Scan complete: {len(findings)} findings")
        for i, f in enumerate(findings[:20]):
            print(f"   {i+1}. {f.get('severity', 'UNKNOWN')} {f.get('cwe_id', 'N/A')} "
                  f"{f.get('file_path', 'N/A')}:{f.get('line_number', 'N/A')} "
                  f"{f.get('vulnerability', 'N/A')[:60]}")
        if len(findings) > 20:
            print(f"   ... and {len(findings) - 20} more")

        if args.output:
            import json as _json
            with open(args.output, "w") as fh:
                _json.dump(findings, fh, indent=2, default=str)
            print(f"   Results saved to {args.output}")

        return 0
    except Exception as e:
        logger.exception("Scan failed")
        print(f"❌ Scan failed: {e}")
        return 1


def cmd_review_diff(args: argparse.Namespace) -> int:
    """Review a diff (Workflow A)."""
    pipeline = _get_pipeline(args.repo_path)

    # Read diff from file or stdin
    if args.diff_file:
        with open(args.diff_file, "r") as f:
            diff_text = f.read()
    elif args.diff_text:
        diff_text = args.diff_text
    else:
        print("❌ No diff provided. Use --diff-text or --diff-file.")
        return 1

    changed_files = args.changed_files.split(",") if args.changed_files else []

    print(f"📝 Reviewing diff for repository: {args.repo_path}")
    print(f"   Changed files: {changed_files or '(auto-detected)'}")

    try:
        result = pipeline.review_diff(
            repository_id=pipeline.db.get_or_create_repository(args.repo_path),
            diff_text=diff_text,
            changed_files=changed_files,
        )

        print(f"\n✅ Review complete:")
        print(f"   Retrieval state: {result['retrieval_state']}")
        print(f"   Retrieval score: {result['retrieval_score']:.2f}")
        print(f"   Correction rounds: {result['correction_rounds']}")
        print(f"   Context chunks: {len(result['context'])}")

        if result.get("llm_review"):
            lr = result["llm_review"]
            print(f"\n   📋 LLM Review:")
            print(f"      Verdict: {lr.get('verdict', 'N/A')}")
            print(f"      Confidence: {lr.get('confidence', 0.0):.2f}")
            print(f"      Reasoning: {lr.get('reasoning', 'N/A')[:200]}")
            print(f"      Evidence citations: {lr.get('evidence_citations', [])}")
            print(f"      Supported by evidence: {lr.get('is_supported_by_evidence', False)}")

        if args.output:
            import json as _json
            with open(args.output, "w") as fh:
                _json.dump(result, fh, indent=2, default=str)
            print(f"\n   Full results saved to {args.output}")

        return 0
    except Exception as e:
        logger.exception("Review failed")
        print(f"❌ Review failed: {e}")
        return 1


def cmd_review_finding(args: argparse.Namespace) -> int:
    """Review a finding (Workflow B)."""
    pipeline = _get_pipeline(args.repo_path)

    # Read finding from file
    if not args.finding_file:
        print("❌ No finding file provided. Use --finding-file.")
        return 1

    with open(args.finding_file, "r") as f:
        import json as _json
        finding = _json.load(f)

    print(f"🔍 Reviewing finding for repository: {args.repo_path}")
    print(f"   CWE: {finding.get('cwe_id', 'N/A')}")
    print(f"   File: {finding.get('file_path', 'N/A')}:{finding.get('line_number', 'N/A')}")

    try:
        repo_id = pipeline.db.get_or_create_repository(args.repo_path)
        result = pipeline.review_finding(repository_id=repo_id, finding=finding)

        print(f"\n✅ Review complete:")
        print(f"   Retrieval state: {result['retrieval_state']}")
        print(f"   Retrieval score: {result['retrieval_score']:.2f}")
        print(f"   Correction rounds: {result['correction_rounds']}")
        print(f"   Context chunks: {len(result['context'])}")

        if result.get("llm_review"):
            lr = result["llm_review"]
            print(f"\n   📋 LLM Review:")
            print(f"      Verdict: {lr.get('verdict', 'N/A')}")
            print(f"      Confidence: {lr.get('confidence', 0.0):.2f}")
            print(f"      Reasoning: {lr.get('reasoning', 'N/A')[:200]}")
            print(f"      Evidence citations: {lr.get('evidence_citations', [])}")
            print(f"      Supported by evidence: {lr.get('is_supported_by_evidence', False)}")

        if args.output:
            with open(args.output, "w") as fh:
                _json.dump(result, fh, indent=2, default=str)
            print(f"\n   Full results saved to {args.output}")

        return 0
    except Exception as e:
        logger.exception("Review failed")
        print(f"❌ Review failed: {e}")
        return 1


def cmd_config(args: argparse.Namespace) -> int:
    """Show current configuration."""
    print("⚙️  FOSS-CHERUB Configuration:")
    print(f"   API host: {API_HOST}:{API_PORT}")
    print(f"   Authorized roots: {AUTHORIZED_ROOTS}")
    print(f"   Model path: {MODEL_PATH or '(not set)'}")
    print(f"   Embedding provider: {EMBEDDING_PROVIDER}")
    print(f"   Embedding model: {EMBEDDING_MODEL_ID or '(not set)'}")
    print(f"   Chat provider: {CHAT_PROVIDER if 'CHAT_PROVIDER' in dir() else 'ollama'}")
    print(f"   Token budget: {TOKEN_BUDGET}")
    print(f"   External provider enabled: {ENABLE_EXTERNAL_PROVIDER}")
    print(f"   Web search enabled: {WEB_SEARCH_ENABLED}")
    return 0


def cmd_calibrate(args: argparse.Namespace) -> int:
    """Calibrate evaluator thresholds from beta evaluation logs."""
    pipeline = _get_pipeline(args.repo_path)

    print(f"🎯 Calibrating evaluator thresholds for: {args.repo_path}")
    print(f"   Target recall: {args.target_recall}")

    try:
        from crag.evaluation.calibration import calibrate_thresholds

        repo_id = pipeline.db.get_or_create_repository(args.repo_path)
        calibrated = calibrate_thresholds(
            pipeline.db, repository_id=repo_id, target_recall=args.target_recall
        )

        print(f"\n✅ Calibration complete:")
        for key, value in calibrated.items():
            print(f"   {key}: {value}")

        print("\n   Apply these thresholds by setting environment variables or passing")
        print("   them to the RetrievalEvaluator constructor.")
        return 0
    except Exception as e:
        logger.exception("Calibration failed")
        print(f"❌ Calibration failed: {e}")
        return 1


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="foss-cherub",
        description="FOSS-CHERUB — AI-powered code review platform",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Index command
    p_index = subparsers.add_parser("index", help="Index a repository")
    p_index.add_argument("repo_path", help="Path to repository")
    p_index.add_argument(
        "--snapshot-type",
        choices=["HEAD", "INDEX", "WORKING_TREE", "UNTRACKED"],
        default="HEAD",
    )
    p_index.add_argument("--force-full", action="store_true", help="Force full reindex")
    p_index.set_defaults(func=cmd_index)

    # Scan command
    p_scan = subparsers.add_parser("scan", help="Scan a repository for vulnerabilities")
    p_scan.add_argument("repo_path", help="Path to repository")
    p_scan.add_argument("--model-path", help="Path to Qwen model")
    p_scan.add_argument("--output", help="Output JSON file")
    p_scan.set_defaults(func=cmd_scan)

    # Review diff command
    p_review_diff = subparsers.add_parser(
        "review-diff", help="Review a diff (Workflow A)"
    )
    p_review_diff.add_argument("repo_path", help="Path to repository")
    p_review_diff.add_argument("--diff-text", help="Diff text inline")
    p_review_diff.add_argument("--diff-file", help="Path to diff file")
    p_review_diff.add_argument(
        "--changed-files", help="Comma-separated list of changed files"
    )
    p_review_diff.add_argument("--output", help="Output JSON file")
    p_review_diff.set_defaults(func=cmd_review_diff)

    # Review finding command
    p_review_finding = subparsers.add_parser(
        "review-finding", help="Review a finding (Workflow B)"
    )
    p_review_finding.add_argument("repo_path", help="Path to repository")
    p_review_finding.add_argument(
        "--finding-file", required=True, help="Path to finding JSON file"
    )
    p_review_finding.add_argument("--output", help="Output JSON file")
    p_review_finding.set_defaults(func=cmd_review_finding)

    # Config command
    p_config = subparsers.add_parser("config", help="Show configuration")
    p_config.set_defaults(func=cmd_config)

    # Calibrate command
    p_calibrate = subparsers.add_parser(
        "calibrate", help="Calibrate evaluator thresholds from beta logs"
    )
    p_calibrate.add_argument("repo_path", help="Path to repository")
    p_calibrate.add_argument(
        "--target-recall",
        type=float,
        default=0.80,
        help="Target recall for calibration (default: 0.80)",
    )
    p_calibrate.set_defaults(func=cmd_calibrate)

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        return 1

    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
