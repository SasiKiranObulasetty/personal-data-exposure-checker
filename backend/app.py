"""FastAPI application entrypoint for Personal Data Exposure Checker."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session

from backend.db import get_db, init_db
from backend.models import (
    AuditHistoryDetail,
    AuditHistorySummary,
    AuditResponse,
    ChecklistRequest,
    ChecklistResponse,
    ProfileAuditRequest,
    SeverityType,
    TextAuditRequest,
)
from backend.services.audit_service import (
    delete_audit_record,
    get_audit_detail,
    list_audit_history,
    run_profile_audit,
    run_text_audit,
)
from backend.services.checklist import build_remediation_checklist

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIR = PROJECT_ROOT / "frontend"
SAMPLES_PATH = PROJECT_ROOT / "data" / "samples.json"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Ensure SQLite tables exist on application startup."""
    init_db()
    yield


app = FastAPI(
    title="Personal Data Exposure Checker",
    description=(
        "Local-first privacy audit engine that scans user-submitted bios, markdown, "
        "resumes, and profile JSON for PII, credentials, and local paths while "
        "storing only masked/sanitized audit records."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def _build_audit_router() -> APIRouter:
    """Create API router mounted under both /api and root paths for compatibility."""
    router = APIRouter()

    @router.get("/health", tags=["System"])
    def health_check() -> dict[str, str]:
        return {
            "status": "ok",
            "service": "Personal Data Exposure Checker",
            "version": "1.0.0",
        }

    @router.post(
        "/audit/text",
        response_model=AuditResponse,
        status_code=status.HTTP_200_OK,
        tags=["Audits"],
    )
    def audit_text_endpoint(
        payload: TextAuditRequest,
        db: Session = Depends(get_db),
    ) -> AuditResponse:
        return run_text_audit(payload, db)

    @router.post(
        "/audit/profile",
        response_model=AuditResponse,
        status_code=status.HTTP_200_OK,
        tags=["Audits"],
    )
    def audit_profile_endpoint(
        payload: ProfileAuditRequest,
        db: Session = Depends(get_db),
    ) -> AuditResponse:
        return run_profile_audit(payload, db)

    @router.get(
        "/audits",
        response_model=list[AuditHistorySummary],
        tags=["History"],
    )
    def list_audits_endpoint(
        limit: int = Query(default=25, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        db: Session = Depends(get_db),
    ) -> list[AuditHistorySummary]:
        return list_audit_history(db, limit=limit, offset=offset)

    @router.get(
        "/audits/{audit_id}",
        response_model=AuditHistoryDetail,
        tags=["History"],
    )
    def get_audit_endpoint(
        audit_id: int,
        db: Session = Depends(get_db),
    ) -> AuditHistoryDetail:
        if audit_id < 1:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="audit_id must be positive.")
        detail = get_audit_detail(db, audit_id)
        if detail is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit record not found.")
        return detail

    @router.delete(
        "/audits/{audit_id}",
        status_code=status.HTTP_200_OK,
        tags=["History"],
    )
    def delete_audit_endpoint(
        audit_id: int,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        if audit_id < 1:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="audit_id must be positive.")
        deleted = delete_audit_record(db, audit_id)
        if not deleted:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit record not found.")
        return {"deleted": True, "audit_id": audit_id}

    @router.get(
        "/checklist",
        response_model=ChecklistResponse,
        tags=["Remediation"],
    )
    def get_checklist_endpoint(
        categories: str = Query(
            default="",
            description="Comma-separated list of exposure categories.",
        ),
        severity_tier: SeverityType = Query(default="Clean"),
    ) -> ChecklistResponse:
        parsed = [c.strip() for c in categories.split(",") if c.strip()] if categories else []
        items = build_remediation_checklist(parsed, severity_tier=severity_tier)
        return ChecklistResponse(severity_tier=severity_tier, items=items)

    @router.post(
        "/checklist",
        response_model=ChecklistResponse,
        tags=["Remediation"],
    )
    def post_checklist_endpoint(payload: ChecklistRequest) -> ChecklistResponse:
        items = build_remediation_checklist(payload.categories, severity_tier=payload.severity_tier)
        return ChecklistResponse(severity_tier=payload.severity_tier, items=items)

    @router.get("/samples", tags=["Samples"])
    def get_samples_endpoint() -> dict[str, Any]:
        if not SAMPLES_PATH.exists():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sample corpus not found.")
        return json.loads(SAMPLES_PATH.read_text(encoding="utf-8"))

    return router


api_router = _build_audit_router()
app.include_router(api_router, prefix="/api")
app.include_router(api_router, include_in_schema=False)


@app.get("/", include_in_schema=False)
def serve_frontend_index() -> FileResponse:
    """Serve the primary SPA entry point."""
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Frontend assets missing.")
    return FileResponse(index_path)


if FRONTEND_DIR.exists():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
