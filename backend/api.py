#!/usr/bin/env python3
from fastapi import FastAPI, UploadFile, File, HTTPException, BackgroundTasks, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from typing import Optional, List, Dict, Any
import tempfile
import shutil
import uuid
from pathlib import Path
import pandas as pd
import json
import sys
import os

# Add parent directory to path to import from root
sys.path.insert(0, str(Path(__file__).parent.parent))

# Import scanner from canonical scanner/ package
from scanner.foss_scanner import FOSSCHERUBScanner
# Import canonical DB adapter
from db.adapter import DatabaseAdapter
# CRAG subsystem
from crag.db import CRAGDatabase
from crag.pipeline import CRAGPipeline, _build_default_retrievers

app = FastAPI(title="FOSS-CHERUB API", version="2.0")

# Enable CORS for Next.js frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3002",
        "http://127.0.0.1:3002",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["*"],
)

# API token protection for state-changing endpoints
API_TOKEN = os.getenv("FOSS_CHERUB_API_TOKEN")

if API_TOKEN:
    print("✓ API token enforcement enabled for write endpoints")
else:
    print("⚠️  WARNING: FOSS_CHERUB_API_TOKEN not set. Write endpoints are unprotected.")


@app.middleware("http")
async def api_token_middleware(request: Request, call_next):
    # Allow health and root without token
    if request.url.path in ("/", "/api/health"):
        return await call_next(request)

    # If token is configured, require it for state-changing operations
    if API_TOKEN and request.method in ("POST", "PUT", "DELETE", "PATCH"):
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer ") or auth[7:] != API_TOKEN:
            return JSONResponse(
                status_code=401,
                content={"detail": "Unauthorized"},
            )

    return await call_next(request)


# Canonical database adapter (SQLite by default, PostgreSQL optional)
db_adapter = DatabaseAdapter()

# CRAG database + pipeline (lazy; initialized on first CRAG request)
_crag_db: Optional[CRAGDatabase] = None
_crag_pipeline: Optional[CRAGPipeline] = None


def get_crag_pipeline() -> Optional[CRAGPipeline]:
    """Lazy-initialize CRAG pipeline on first use."""
    global _crag_db, _crag_pipeline
    if _crag_pipeline is not None:
        return _crag_pipeline

    try:
        _crag_db = CRAGDatabase()
        # Ensure FTS5 triggers exist
        from crag.indexing.fts_sync import FTSSync
        FTSSync(_crag_db).ensure_triggers()

        # Build all 4 independent retrieval paths
        retrievers = _build_default_retrievers(
            _crag_db, os.getcwd()
        )

        _crag_pipeline = CRAGPipeline(
            db=_crag_db,
            retrievers=retrievers,
            repo_path=os.getcwd(),
        )
        print("✓ CRAG pipeline initialized with 4 independent retrieval paths")
    except Exception as e:
        print(f"⚠️  CRAG pipeline initialization failed: {e}")
        _crag_db = None
        _crag_pipeline = None

    return _crag_pipeline


# In-memory store for scan status during transition (will migrate to DB)
scans_db: Dict[str, Dict[str, Any]] = {}

# Scanner is lazily loaded on first use — no crash at import if model missing
_scanner: Optional[FOSSCHERUBScanner] = None
MODEL_PATH = os.getenv(
    "FOSS_CHERUB_MODEL_PATH",
    "data_processing/merged_model",
)


def get_scanner() -> Optional[FOSSCHERUBScanner]:
    """Lazy-load scanner on first use. Returns None if model unavailable."""
    global _scanner
    if _scanner is None:
        if not os.path.isdir(MODEL_PATH):
            print(
                f"⚠️  Model path not found: {MODEL_PATH}. "
                "Scanner will be unavailable until model is provided."
            )
            return None
        try:
            _scanner = FOSSCHERUBScanner(None, MODEL_PATH)
            print("✓ Scanner initialized lazily")
        except Exception as e:
            print(f"⚠️  Scanner initialization failed: {e}")
            return None
    return _scanner


@app.on_event("startup")
async def startup_event():
    print("✓ API ready (scanner will load on first scan)")


class ScanRequest(BaseModel):
    repo_url: Optional[str] = None
    scan_name: Optional[str] = "Unnamed Scan"


class ScanResponse(BaseModel):
    scan_id: str
    status: str
    message: str


@app.get("/")
def root():
    return {"message": "FOSS-CHERUB API v2.0", "status": "online"}


@app.get("/api/health")
def health_check():
    scanner_available = get_scanner() is not None
    return {
        "status": "healthy",
        "service": "FOSS-CHERUB API",
        "scanner_available": scanner_available,
    }


@app.get("/api/db/status")
def check_db_status():
    """Check database connection status."""
    try:
        version = db_adapter.get_schema_version()
        return {
            "database": "connected",
            "schema_version": version,
            "adapter": "sqlite" if not db_adapter.use_postgres else "postgres",
        }
    except Exception as e:
        return {
            "database": "error",
            "error": str(e),
            "schema_version": 0,
        }


@app.post("/api/scans", response_model=ScanResponse)
async def create_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """Start a new scan from a Git repository URL."""
    scan_id = str(uuid.uuid4())

    if not request.repo_url:
        raise HTTPException(status_code=400, detail="repo_url is required")

    scans_db[scan_id] = {
        "id": scan_id,
        "name": request.scan_name,
        "repo_url": request.repo_url,
        "status": "running",
        "findings": [],
        "stats": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0},
    }

    background_tasks.add_task(run_scan_task, scan_id, request.repo_url, False)

    return ScanResponse(
        scan_id=scan_id,
        status="running",
        message=f"Scan started for {request.repo_url}",
    )


@app.post("/api/scans/upload", response_model=ScanResponse)
async def upload_scan(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
):
    """Upload a ZIP/TAR file and scan it."""
    scan_id = str(uuid.uuid4())

    # Save uploaded file
    temp_dir = tempfile.mkdtemp()
    file_path = Path(temp_dir) / file.filename

    with open(file_path, "wb") as f:
        shutil.copyfileobj(file.file, f)

    scans_db[scan_id] = {
        "id": scan_id,
        "name": file.filename,
        "repo_url": f"Uploaded: {file.filename}",
        "status": "running",
        "findings": [],
        "stats": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0},
    }

    background_tasks.add_task(run_scan_task, scan_id, str(file_path), True)

    return ScanResponse(
        scan_id=scan_id,
        status="running",
        message="File uploaded, scanning...",
    )


def run_scan_task(scan_id: str, target_path: str, is_upload: bool) -> None:
    """Background task to run the actual scan."""
    try:
        scanner = get_scanner()
        if scanner is None:
            scans_db[scan_id].update(
                {
                    "status": "failed",
                    "error": "Scanner unavailable: model path not found or initialization failed",
                }
            )
            return

        # Clone Git repo into a temp directory if not an uploaded archive
        work_dir = target_path
        if not is_upload:
            temp_dir = tempfile.mkdtemp()
            import git

            git.Repo.clone_from(
                target_path,
                temp_dir,
                depth=1,
                single_branch=True,
                no_checkout=False,
            )
            work_dir = temp_dir

        # Run scanner
        df: pd.DataFrame = scanner.scan_path(work_dir)

        findings = df.to_dict("records") if not df.empty else []

        stats = {
            "total": len(findings),
            "critical": len(
                [f for f in findings if f.get("severity") == "CRITICAL"]
            ),
            "high": len([f for f in findings if f.get("severity") == "HIGH"]),
            "medium": len([f for f in findings if f.get("severity") == "MEDIUM"]),
            "low": len([f for f in findings if f.get("severity") == "LOW"]),
        }

        scans_db[scan_id].update(
            {"status": "completed", "findings": findings, "stats": stats}
        )

        # Cleanup cloned repo
        if not is_upload:
            shutil.rmtree(work_dir, ignore_errors=True)

    except Exception as e:
        scans_db[scan_id].update({"status": "failed", "error": str(e)})


@app.get("/api/scans")
def list_scans():
    """Get all scans."""
    return {"scans": list(scans_db.values())}


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str):
    """Get a specific scan with findings."""
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scans_db[scan_id]


@app.get("/api/scans/{scan_id}/findings/{finding_id}")
def get_finding_detail(scan_id: str, finding_id: int):
    """Get detailed info for a single finding."""
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")

    findings = scans_db[scan_id]["findings"]
    if finding_id < 0 or finding_id >= len(findings):
        raise HTTPException(status_code=404, detail="Finding not found")

    return findings[finding_id]


@app.get("/api/scans/{scan_id}/findings/{finding_id}/mitigation")
def get_finding_mitigation(scan_id: str, finding_id: int):
    """Get AI-generated mitigation for a specific finding."""
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")

    findings = scans_db[scan_id]["findings"]
    if finding_id < 0 or finding_id >= len(findings):
        raise HTTPException(status_code=404, detail="Finding not found")

    finding = findings[finding_id]

    # Generate AI mitigation using the scanner's Qwen model
    scanner = get_scanner()
    if scanner is None:
        return {"mitigation": "Scanner unavailable: model not loaded."}

    try:
        mitigation = scanner.generate_mitigation(
            finding.get("vulnerability", ""),
            finding.get("code_snippet", ""),
            finding.get("cwe_id", ""),
            finding.get("primary_language", ""),
        )
        return {"mitigation": mitigation}
    except Exception as e:
        return {"mitigation": f"Error generating mitigation: {str(e)}"}


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: str):
    """Delete a scan."""
    if scan_id not in scans_db:
        raise HTTPException(status_code=404, detail="Scan not found")
    del scans_db[scan_id]
    return {"message": "Scan deleted"}


# ------------------------------------------------------------------
# CRAG endpoints (CRAG-1)
# ------------------------------------------------------------------
class IndexRequest(BaseModel):
    repo_path: str
    snapshot_type: Optional[str] = "HEAD"
    force_full: Optional[bool] = False


class IndexResponse(BaseModel):
    status: str
    stats: Dict[str, Any]


class DiffReviewRequest(BaseModel):
    repo_path: str
    diff_text: str
    changed_files: Optional[List[str]] = None


class DiffReviewResponse(BaseModel):
    status: str
    result: Dict[str, Any]


class FindingReviewRequest(BaseModel):
    repo_path: str
    finding: Dict[str, Any]


class FindingReviewResponse(BaseModel):
    status: str
    result: Dict[str, Any]


from crag.security import is_authorized_root, validate_path  # noqa: E402


def _get_repo_id(pipeline: CRAGPipeline, repo_path: str) -> str:
    """Get or create repository id for a local path."""
    if not is_authorized_root(repo_path):
        raise HTTPException(
            status_code=403,
            detail=f"Repository path not authorized: {repo_path}",
        )
    ok, canon_path = validate_path(repo_path)
    if not ok:
        raise HTTPException(status_code=400, detail=canon_path)
    # pipeline.db is the CRAGDatabase instance
    repo_id = pipeline.db.get_or_create_repository(canon_path)
    return repo_id


@app.post("/api/index", response_model=IndexResponse)
def api_index(request: IndexRequest):
    """Trigger repository indexing (CRAG-1)."""
    pipeline = get_crag_pipeline()
    if pipeline is None:
        raise HTTPException(
            status_code=503,
            detail="CRAG pipeline unavailable",
        )

    repo_id = _get_repo_id(pipeline, request.repo_path)

    try:
        stats = pipeline.index_repository(
            repo_path=request.repo_path,
            snapshot_type=request.snapshot_type or "HEAD",
            force_full=request.force_full or False,
        )
        return IndexResponse(status="completed", stats=stats)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Indexing failed: {str(e)}")


@app.post("/api/review/diff", response_model=DiffReviewResponse)
def api_review_diff(request: DiffReviewRequest):
    """Diff-driven general code review (Workflow A, CRAG-1)."""
    pipeline = get_crag_pipeline()
    if pipeline is None:
        raise HTTPException(
            status_code=503,
            detail="CRAG pipeline unavailable",
        )

    repo_id = _get_repo_id(pipeline, request.repo_path)

    try:
        result = pipeline.review_diff(
            repository_id=repo_id,
            diff_text=request.diff_text,
            changed_files=request.changed_files or [],
        )
        return DiffReviewResponse(status="completed", result=result)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Review failed: {str(e)}")


@app.post("/api/review/finding", response_model=FindingReviewResponse)
def api_review_finding(request: FindingReviewRequest):
    """Finding-driven investigation (Workflow B, CRAG-1)."""
    pipeline = get_crag_pipeline()
    if pipeline is None:
        raise HTTPException(
            status_code=503,
            detail="CRAG pipeline unavailable",
        )

    repo_id = _get_repo_id(pipeline, request.repo_path)

    try:
        result = pipeline.review_finding(
            repository_id=repo_id,
            finding=request.finding,
        )
        return FindingReviewResponse(status="completed", result=result)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Review failed: {str(e)}")


@app.get("/api/crag/eval/logs")
def api_crag_eval_logs(limit: int = 50):
    """Get retrieval evaluation logs for threshold calibration (CRAG-1)."""
    pipeline = get_crag_pipeline()
    if pipeline is None:
        raise HTTPException(
            status_code=503,
            detail="CRAG pipeline unavailable",
        )

    try:
        cur = pipeline.db._execute(
            """
            SELECT * FROM retrieval_eval_logs
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        )
        logs = pipeline.db._fetchall(cur)
        return {"logs": logs, "count": len(logs)}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Telemetry read failed: {str(e)}")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8082)
