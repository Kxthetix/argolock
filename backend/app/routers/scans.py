from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, BackgroundTasks, Depends, Query
from loguru import logger

from app.database import get_db
from app.config import settings
from app.services.rate_limiter import rate_limiter
from app.models.scan import (
    CreateScanRequest, ScopeDraftRequest, ScanDocument, ScanStatus, ScanPhase
)
from app.routers.auth import get_current_user, require_role
from app.services.scope_validator import validate_scope, normalize_target, SAFE_TEST_TARGETS
from app.services.target_authorization_service import target_auth_service
from agents.toolset_agents import ScopeWritingAgent, build_scan_agent_plan
from workers.celery_app import run_full_pipeline

router = APIRouter()


def _serialize(doc: dict) -> dict:
    """Convert MongoDB ObjectId and datetime for JSON serialization with explicit UTC 'Z' suffix."""
    if not doc:
        return doc
    doc.pop("_id", None)
    for k, v in list(doc.items()):
        if isinstance(v, datetime):
            if v.tzinfo is None:
                v = v.replace(tzinfo=timezone.utc)
            doc[k] = v.isoformat().replace("+00:00", "Z")
        elif isinstance(v, dict):
            _serialize(v)
        elif isinstance(v, list):
            for item in v:
                if isinstance(item, dict):
                    _serialize(item)
    return doc


@router.post("/scope-draft")
async def draft_scan_scope(
    request: ScopeDraftRequest,
    current_user: Dict[str, Any] = Depends(require_role("analyst", "admin")),
):
    """Prepare a narrow scope draft; this endpoint never authorizes or starts a scan."""
    del current_user
    return ScopeWritingAgent().draft(request.target, request.excluded_paths)


@router.post("", status_code=201)
async def create_scan(
    request: CreateScanRequest,
    current_user: Dict[str, Any] = Depends(require_role("analyst", "admin")),
):
    """Create a new scan and enqueue the pipeline after strict authorization verification."""
    db = get_db()
    target = request.scope.target

    # ── Rate Limit Verification ───────────────────────────────────────────────
    user_tenant = current_user.get("tenant_id", "tenant_default")
    rate_limiter.check_rate_limit(f"scan:{user_tenant}", max_requests=settings.rate_limit_per_minute, window_seconds=60)

    # ── Scope & Non-Assessable Validation ─────────────────────────────────────
    is_valid, reason = await validate_scope(
        target,
        request.scope.authorized,
    )
    if not is_valid:
        raise HTTPException(status_code=400, detail=f"Scope validation failed: {reason}")

    # ── Target Ownership & Stored Scope/Exclusions Verification ──────────────
    norm_target = normalize_target(target)
    is_benchmark = norm_target in SAFE_TEST_TARGETS or any(norm_target.endswith(f".{t}") for t in SAFE_TEST_TARGETS)

    if not is_benchmark:
        auth = await target_auth_service.get_authorization_by_target(target)
        if not auth:
            raise HTTPException(
                status_code=400,
                detail=f"Target '{target}' is not registered in ARGOLOCK asset authorization inventory. Explicit pre-authorization required."
            )
        if not auth.ownership_verified:
            raise HTTPException(
                status_code=400,
                detail=f"Target '{target}' lacks verified ownership proof (DNS TXT or well-known challenge token required)."
            )
        if not auth.scope:
            raise HTTPException(
                status_code=400,
                detail=f"Target authorization for '{target}' is missing stored scope definitions."
            )
        now = datetime.now(timezone.utc)
        if auth.testing_window_end and now > auth.testing_window_end:
            raise HTTPException(
                status_code=400,
                detail=f"Target authorization testing window expired at {auth.testing_window_end.isoformat()}."
            )

    # ── Create scan document ──────────────────────────────────────────────────
    tenant_id = current_user.get("tenant_id", "tenant_default")
    agent_plan = build_scan_agent_plan(
        target=target,
        excluded_paths=request.scope.excluded_paths,
        safe_mode=request.config.safe_mode,
        enable_exploitation=request.config.enable_exploitation,
    )
    scan = ScanDocument(
        name=request.name or f"Scan of {request.scope.target}",
        scope=request.scope,
        config=request.config,
        status=ScanStatus.QUEUED,
        tenant_id=tenant_id,
        agent_plan=agent_plan,
    )

    doc_data = _serialize(scan.model_dump())
    await db["scans"].insert_one(scan.model_dump())
    logger.info(f"Scan {scan.id} created for target: {request.scope.target} (tenant={tenant_id})")

    # ── Enqueue Celery pipeline ───────────────────────────────────────────────
    run_full_pipeline.delay(scan.id, scan.model_dump())
    logger.info(f"Scan {scan.id} pipeline enqueued")

    return {"scan_id": scan.id, "status": scan.status, "message": reason}


@router.get("")
async def list_scans(
    skip: int = 0,
    limit: int = 20,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """List all scans for the current tenant ordered by creation date."""
    db = get_db()
    user_tenant = current_user.get("tenant_id", "tenant_default")
    tenant_filter = {"$or": [{"tenant_id": user_tenant}, {"tenant_id": {"$exists": False}}]}
    cursor = db["scans"].find(tenant_filter, {"_id": 0}).sort("created_at", -1).skip(skip).limit(limit)
    scans = await cursor.to_list(length=limit)
    scans = [_serialize(s) for s in scans]
    return {"scans": scans, "skip": skip, "limit": limit}


@router.post("/{scan_id}/cancel")
async def cancel_scan(
    scan_id: str,
    current_user: Dict[str, Any] = Depends(require_role("analyst", "admin")),
):
    """Cancel an active or queued scan immediately with tenant isolation check."""
    db = get_db()
    scan = await db["scans"].find_one({"id": scan_id})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    user_tenant = current_user.get("tenant_id", "tenant_default")
    doc_tenant = scan.get("tenant_id")
    if doc_tenant and doc_tenant != user_tenant:
        raise HTTPException(
            status_code=403,
            detail=f"Tenant access denied: scan belongs to another organization (user tenant: '{user_tenant}')",
        )

    now = datetime.now(timezone.utc)
    now_str = now.isoformat().replace("+00:00", "Z")
    await db["scans"].update_one(
        {"id": scan_id},
        {"$set": {
            "status": ScanStatus.CANCELLED.value,
            "cancelled_at": now_str,
            "current_phase": "Cancelled by operator",
        }}
    )
    logger.info(f"Scan {scan_id} cancelled by {current_user.get('email', 'operator')}")
    return {"scan_id": scan_id, "status": "cancelled", "message": "Scan cancelled successfully"}


@router.get("/{scan_id}")
async def get_scan(
    scan_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Get a single scan by ID with tenant verification."""
    db = get_db()
    doc = await db["scans"].find_one({"id": scan_id}, {"_id": 0})
    if not doc:
        raise HTTPException(status_code=404, detail="Scan not found")

    user_tenant = current_user.get("tenant_id", "tenant_default")
    doc_tenant = doc.get("tenant_id")
    if doc_tenant and doc_tenant != user_tenant:
        raise HTTPException(
            status_code=403,
            detail=f"Tenant access denied: scan belongs to another organization (user tenant: '{user_tenant}')",
        )
    return _serialize(doc)


@router.get("/{scan_id}/findings")
async def get_scan_findings(
    scan_id: str,
    severity: Optional[str] = None,
    skip: int = 0,
    limit: int = 100,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Get findings for a scan, with tenant isolation verification."""
    db = get_db()

    # Verify scan exists and belongs to current tenant
    scan = await db["scans"].find_one({"id": scan_id})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    user_tenant = current_user.get("tenant_id", "tenant_default")
    doc_tenant = scan.get("tenant_id")
    if doc_tenant and doc_tenant != user_tenant:
        raise HTTPException(
            status_code=403,
            detail=f"Tenant access denied: scan belongs to another organization (user tenant: '{user_tenant}')",
        )

    query: Dict[str, Any] = {"scan_id": scan_id}
    if severity:
        query["severity"] = {"$regex": f"^{severity.strip()}$", "$options": "i"}

    cursor = db["findings"].find(query, {"_id": 0}).sort("cvss_score", -1).skip(skip).limit(limit)
    findings = await cursor.to_list(length=limit)

    # Clean / sanitize findings on read
    from agents.vulnerability_agent import VulnerabilityAgent
    for f in findings:
        updated = False
        title = f.get("title")
        desc = f.get("description", "") or f.get("msg", "")
        tool = f.get("tool_source", "")

        if not title or title.strip() in ("", "Unknown Finding", "Unknown", "None"):
            title = (
                f.get("name")
                or f.get("template_name")
                or f.get("msg")
                or f.get("vulnerability")
                or f.get("vulnerability_type")
                or f.get("id")
            )
            if not title and desc:
                title = desc.split(".")[0].strip()
                if len(title) > 75:
                    title = title[:72] + "..."
            if not title:
                title = f"Security Issue Discovered ({tool or 'Scanner'})"
            f["title"] = title
            updated = True

        owasp = f.get("owasp_category")
        if not owasp or owasp.strip() in ("", "Unknown", "None"):
            f["owasp_category"] = VulnerabilityAgent.infer_owasp_category(f["title"], desc, tool)
            updated = True

        if updated and f.get("id"):
            await db["findings"].update_one(
                {"id": f["id"]},
                {"$set": {"title": f["title"], "owasp_category": f["owasp_category"]}}
            )

    total = await db["findings"].count_documents(query)
    findings = [_serialize(f) for f in findings]
    return {"findings": findings, "total": total, "skip": skip, "limit": limit}


@router.get("/{scan_id}/native-intelligence")
async def get_scan_native_intelligence(
    scan_id: str,
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Return shadow predictions linked to scanner observations for this tenant's scan."""
    db = get_db()
    scan = await db["scans"].find_one({"id": scan_id})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    user_tenant = current_user.get("tenant_id", "tenant_default")
    doc_tenant = scan.get("tenant_id")
    if doc_tenant and doc_tenant != user_tenant:
        raise HTTPException(
            status_code=403,
            detail=f"Tenant access denied: scan belongs to another organization (user tenant: '{user_tenant}')",
        )

    query = {"scan_id": scan_id}
    cursor = (
        db["native_intelligence_shadow"]
        .find(query, {"_id": 0})
        .sort("source_record_id", 1)
        .skip(skip)
        .limit(limit)
    )
    predictions = await cursor.to_list(length=limit)
    total = await db["native_intelligence_shadow"].count_documents(query)
    return {
        "mode": "shadow",
        "predictions_are_findings": False,
        "predictions": predictions,
        "total": total,
        "skip": skip,
        "limit": limit,
    }


@router.delete("/{scan_id}")
async def cancel_scan(scan_id: str):
    """Cancel a running scan."""
    db = get_db()
    result = await db["scans"].update_one(
        {"id": scan_id, "status": {"$in": ["pending", "running", "recon", "scanning"]}},
        {"$set": {"status": ScanStatus.CANCELLED.value, "completed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")}}
    )
    if result.modified_count == 0:
        raise HTTPException(status_code=404, detail="Scan not found or not cancellable")
    return {"message": "Scan cancelled"}




