"""Worker-owned application context shared by terminal and CLI workflows."""
from dataclasses import asdict, dataclass, field
import json
from threading import Event
from uuid import uuid4

from crag.db import CRAGDatabase
from crag.git_reader import diff_text, extract_changed_files
from crag.security import authorize_repo_path, resolve_repo_file
from .result import IndexResult
from .review_service import ReviewService


class TaskCancelled(Exception):
    pass


@dataclass
class Task:
    kind: str
    id: str = field(default_factory=lambda: str(uuid4()))
    cancel: Event = field(default_factory=Event)
    status: str = "running"

    def checkpoint(self):
        if self.cancel.is_set():
            raise TaskCancelled("Cancelled at a safe boundary")


class Workspace:
    def __init__(self, repo_path="."):
        self.repo_path = authorize_repo_path(repo_path, must_exist_dir=True)

    def read(self):
        with CRAGDatabase() as db:
            repo = db.get_repository_by_path(self.repo_path)
            if not repo:
                return {"findings": [], "reviews": [], "files": 0, "units": 0}
            rid = repo["id"]
            findings = db.get_findings_for_repository(rid)
            ai_reviews = db.get_finding_ai_reviews_for_repository(rid)
            for finding in findings:
                finding["ai_review"] = ai_reviews.get(finding["id"])
            reviews = ReviewService(db, None).list_reviews(repository_id=rid, limit=500)
            counts = db.get_index_counts(rid)
            return dict(counts, findings=findings, reviews=reviews, ai_reviews=ai_reviews)

    def run(self, task, payload, emit=lambda message: None):
        if task.kind == "range":
            from .range_review import review_range
            try:
                task.checkpoint()
                emit("Reviewing commit range · reading immutable git blobs")
                result = review_range(
                    self.repo_path,
                    payload["base"],
                    payload["head"],
                    enable_inference=payload.get("enable_inference", False),
                    checkpoint=task.checkpoint,
                )
                task.checkpoint()
                task.status = "completed"
                emit("Completed")
                return result
            except Exception as exc:
                task.status = "cancelled" if isinstance(exc, TaskCancelled) else "failed"
                raise

        # Connections and pipelines never leave the worker that created them.
        db = CRAGDatabase()
        record_id = None
        try:
            task.checkpoint()
            rid = db.get_or_create_repository(self.repo_path)
            if task.kind in ("diff", "finding"):
                record_id = db.create_review(rid, self.repo_path, workflow=task.kind)
            elif task.kind == "scan":
                record_id = db.create_scan(rid, scan_name="Repository scan")
            db.commit()
            emit("Preparing " + task.kind)
            task.checkpoint()
            if task.kind == "index":
                from crag.indexing.coordinator import IndexingCoordinator
                emit("Indexing repository · parsing files and updating retrieval index")
                stats = IndexingCoordinator(db=db, repo_path=self.repo_path).index_repository(
                    snapshot_type=payload.get("snapshot_type", "HEAD"),
                    force_full=payload.get("force_full", False),
                )
                result = IndexResult(
                    repository_id=stats.get("repository_id", ""),
                    snapshot_id=stats.get("snapshot_id", ""),
                    snapshot_type=stats.get("snapshot_type", payload.get("snapshot_type", "HEAD")),
                    files_total=stats.get("files_total", 0),
                    files_indexed=stats.get("files_indexed", 0),
                    files_skipped=stats.get("files_skipped", 0),
                    files_deleted=stats.get("files_deleted", 0),
                    units_created=stats.get("units_created", 0),
                    symbols_created=stats.get("symbols_created", 0),
                    imports_created=stats.get("imports_created", 0),
                    calls_created=stats.get("calls_created", 0),
                    fts_rows=stats.get("fts_rows", 0),
                )
                task.checkpoint()
                db.commit()
            elif task.kind == "scan":
                from .scan_service import ScanService
                from crag.config import MODEL_PATH
                emit("Scanning repository · static analysis and available local model")
                result = ScanService(payload.get("model_path") or MODEL_PATH or "").scan_path(rid, self.repo_path)
                task.checkpoint()
                result.scan_id = record_id
                for finding in result.findings:
                    data = asdict(finding)
                    for key in ("id", "scan_id", "repository_id", "primary_language", "message"):
                        data.pop(key, None)
                    if not isinstance(data.get("taint_flow"), (str, type(None))):
                        data["taint_flow"] = json.dumps(data["taint_flow"])
                    finding.id = db.insert_finding(record_id, rid, **data)
                    finding.scan_id = record_id
                db.update_scan_status(record_id, "completed")
                db.commit()
            elif task.kind == "verify":
                from .verification_service import VerificationService
                all_findings = db.get_findings_for_repository(rid)
                target_ids = set(payload.get("finding_ids") or [])
                selected = [f for f in all_findings if not target_ids or f["id"] in target_ids]
                emit(f"Checking {len(selected)} issue(s) with AI…")
                verifier = VerificationService(self.repo_path, db=db)
                result = verifier.verify_findings(selected, emit=emit, checkpoint=task.checkpoint)
                db.commit()
                task.status = "completed"
                emit(f"AI check finished for {len(result)} issue(s)")
                return result
            else:
                from crag.pipeline import CRAGPipeline, _build_default_retrievers
                from crag.review import Reviewer
                instructions = payload.get("instructions", "")
                enable_inference = payload.get("enable_inference", False)
                emit("Retrieving repository evidence and generating review")
                service = ReviewService(
                    db,
                    CRAGPipeline(
                        db=db,
                        repo_path=self.repo_path,
                        retrievers=_build_default_retrievers(db, self.repo_path),
                        reviewer=Reviewer(db),
                    ),
                )
                task.checkpoint()
                if task.kind == "diff":
                    diff = payload.get("diff", "").strip()
                    if not diff:
                        diff = diff_text(self.repo_path, timeout=15)
                    if not diff.strip():
                        raise ValueError("No changes to review. Paste a diff or change tracked files.")
                    files = extract_changed_files(diff)
                    result = service.review_diff_by_path(
                        self.repo_path,
                        diff,
                        files,
                        instructions=instructions,
                        enable_inference=enable_inference,
                    )
                else:
                    finding = json.loads(payload["finding"])
                    if not isinstance(finding, dict):
                        raise ValueError("Finding must be a JSON object")
                    result = service.review_finding_by_path(
                        self.repo_path,
                        finding,
                        instructions=instructions,
                        enable_inference=enable_inference,
                    )
                task.checkpoint()
                if result.llm_review.verdict == "error":
                    raise ValueError(result.llm_review.reasoning)
                result.review_id = record_id
                service.persist_review(result)
                db.commit()
            task.status = "completed"
            emit("Completed")
            return result
        except Exception as exc:
            db.rollback()
            task.status = "cancelled" if isinstance(exc, TaskCancelled) else "failed"
            if record_id:
                if task.kind == "scan":
                    db.update_scan_status(record_id, task.status)
                else:
                    db.update_review(record_id, status=task.status, llm_reasoning=str(exc), completed_at=db._now())
                db.commit()
            raise
        finally:
            db.close()

    def source(self, path, line=1):
        target = resolve_repo_file(self.repo_path, path, must_exist=True)
        text = target.read_text(errors="replace")
        return text, max(0, int(line) - 1)
