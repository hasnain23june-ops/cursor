from __future__ import annotations

import re
from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.adapters import ADAPTERS, tool_statuses
from app.adapters.oscap_tool import list_benchmarks
from app.adapters.tshark_tool import CAPTURES, list_interfaces
from app.db import get_db
from app.models import AuditEvent, CveRecord, Finding, Job, ScopeEntry
from app.routers.auth import current_user
from app.schemas import JobIn, ScopeIn
from app.scope import ScopeError, normalize_scope_value
from app.services.jobs import (
    MAX_RUNNING,
    enforce_job_scope,
    new_job,
    prepare_params,
    running_count,
    schedule,
    scope_items,
    write_audit,
)
from app.services.params import ACTIONS
from app.services.present import present_audit, present_cve, present_finding, present_job, present_scope
from app.util import new_id, utcnow

router = APIRouter()

_SEVERITIES = {"info", "low", "medium", "high", "critical"}
_STATUSES = {"queued", "running", "succeeded", "failed", "refused"}
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,7}$")


def _limit(value: int) -> int:
    if value < 1:
        return 1
    return min(value, 200)


def _like(value: str) -> str:
    cleaned = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{cleaned[:80]}%"


@router.get("/overview")
def overview(db: Session = Depends(get_db), _user: str = Depends(current_user)) -> dict:
    job_counts = {status: 0 for status in _STATUSES}
    for status, count in db.query(Job.status, func.count()).group_by(Job.status):
        job_counts[status] = count
    finding_counts = {severity: 0 for severity in ("critical", "high", "medium", "low", "info")}
    for severity, count in db.query(Finding.severity, func.count()).group_by(Finding.severity):
        if severity in finding_counts:
            finding_counts[severity] = count
    recent_jobs = db.query(Job).order_by(Job.created_at.desc()).limit(8).all()
    recent_findings = (
        db.query(Finding, Job.tool).join(Job, Finding.job_id == Job.id).order_by(Finding.created_at.desc()).limit(8).all()
    )
    tools = [asdict(item) for item in tool_statuses()]
    return {
        "scope_count": db.query(ScopeEntry).count(),
        "job_counts": job_counts,
        "finding_counts": finding_counts,
        "tools": tools,
        "live_tools": sum(1 for item in tools if item["available"]),
        "recent_jobs": [present_job(job, detail=False) for job in recent_jobs],
        "recent_findings": [present_finding(row, tool) for row, tool in recent_findings],
    }


@router.get("/scope")
def list_scope(db: Session = Depends(get_db), _user: str = Depends(current_user)) -> dict:
    rows = db.query(ScopeEntry).order_by(ScopeEntry.created_at.asc()).all()
    return {"entries": [present_scope(row) for row in rows]}


@router.post("/scope", status_code=201)
def add_scope(body: ScopeIn, db: Session = Depends(get_db), user: str = Depends(current_user)) -> dict:
    try:
        value = normalize_scope_value(body.kind, body.value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    label = re.sub(r"[\x00-\x1f]", "", body.label).strip()[:200]
    row = ScopeEntry(id=new_id("scope"), kind=body.kind, value=value, label=label, created_at=utcnow())
    db.add(row)
    try:
        write_audit(db, actor=user, action="scope.add", target=value, outcome="recorded", detail=label or body.kind)
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="That scope entry already exists.") from exc
    db.refresh(row)
    return present_scope(row)


@router.delete("/scope/{entry_id}")
def delete_scope(entry_id: str, db: Session = Depends(get_db), user: str = Depends(current_user)) -> dict:
    row = db.get(ScopeEntry, entry_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Scope entry not found")
    value = row.value
    db.delete(row)
    write_audit(db, actor=user, action="scope.delete", target=value, outcome="recorded", detail="Removed from the allow-list.")
    db.commit()
    return {"ok": True}


@router.get("/tools")
def tools(_user: str = Depends(current_user)) -> dict:
    rows = []
    for adapter_status in tool_statuses():
        payload = asdict(adapter_status)
        adapter = next(item for item in ADAPTERS if item.name == adapter_status.tool)
        payload["blurb"] = adapter.blurb
        payload["actions"] = sorted(ACTIONS[adapter.name])
        rows.append(payload)
    return {"tools": rows}


@router.get("/tools/tshark/interfaces")
def tshark_interfaces(_user: str = Depends(current_user)) -> dict:
    return list_interfaces()


@router.get("/tools/oscap/benchmarks")
def oscap_benchmarks(_user: str = Depends(current_user)) -> dict:
    return {"benchmarks": list_benchmarks()}


@router.get("/jobs")
def list_jobs(
    tool: str = "",
    status: str = "",
    limit: int = 100,
    db: Session = Depends(get_db),
    _user: str = Depends(current_user),
) -> dict:
    query = db.query(Job)
    if tool:
        if tool not in ACTIONS:
            raise HTTPException(status_code=400, detail="Unknown tool")
        query = query.filter(Job.tool == tool)
    if status:
        if status not in _STATUSES:
            raise HTTPException(status_code=400, detail="Unknown status")
        query = query.filter(Job.status == status)
    rows = query.order_by(Job.created_at.desc()).limit(_limit(limit)).all()
    return {"jobs": [present_job(row, detail=False) for row in rows]}


@router.post("/jobs", status_code=201)
def create_job(body: JobIn, db: Session = Depends(get_db), user: str = Depends(current_user)):
    try:
        params = prepare_params(body.tool, body.action, body.params)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    entries = scope_items(db)
    try:
        enforce_job_scope(body.tool, body.action, params, entries)
    except ScopeError as exc:
        job = new_job(
            tool=body.tool,
            action=body.action,
            mode=body.mode,
            params=params,
            entries=entries,
            actor=user,
            status="refused",
            summary="Refused. Target is outside the authorized scope.",
            error=str(exc),
        )
        db.add(job)
        write_audit(
            db,
            actor=user,
            action="job.refused",
            target=str(exc)[:400],
            outcome="refused",
            detail=str(exc),
            job_id=job.id,
        )
        db.commit()
        raise HTTPException(status_code=403, detail={"message": str(exc), "job_id": job.id}) from exc
    inline = body.mode == "demo" and body.tool != "tshark"
    if not inline and running_count(db) >= MAX_RUNNING:
        raise HTTPException(status_code=429, detail="Three jobs are already running. Wait for one to finish.")
    job = new_job(
        tool=body.tool,
        action=body.action,
        mode=body.mode,
        params=params,
        entries=entries,
        actor=user,
        status="queued",
    )
    db.add(job)
    target = ", ".join(params.get("targets") or []) or body.tool
    write_audit(
        db,
        actor=user,
        action="job.create",
        target=target[:400],
        outcome="queued",
        detail=f"{body.mode} {body.tool} {body.action}",
        job_id=job.id,
    )
    db.commit()
    schedule(job.id, inline=inline)
    db.expire_all()
    stored = db.get(Job, job.id)
    if stored is None:
        raise HTTPException(status_code=500, detail="Job disappeared before it could be read back.")
    return present_job(stored, detail=True)


@router.get("/jobs/{job_id}")
def get_job(job_id: str, db: Session = Depends(get_db), _user: str = Depends(current_user)) -> dict:
    job = db.get(Job, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")
    return present_job(job, detail=True)


@router.post("/jobs/{job_id}/stop")
def stop_job(job_id: str, db: Session = Depends(get_db), user: str = Depends(current_user)) -> dict:
    job = db.get(Job, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")
    if job.tool != "tshark" or job.action != "capture" or job.status not in {"queued", "running"}:
        raise HTTPException(status_code=409, detail="Only a running capture can be stopped.")
    if not CAPTURES.request_stop(job_id):
        raise HTTPException(status_code=409, detail="The capture is not running yet. Try again in a moment.")
    write_audit(db, actor=user, action="capture.stop", target=job_id, outcome="requested", detail="Operator stopped the capture.", job_id=job_id)
    db.commit()
    return present_job(job, detail=False)


@router.get("/findings")
def list_findings(
    severity: str = "",
    tool: str = "",
    q: str = "",
    limit: int = 100,
    db: Session = Depends(get_db),
    _user: str = Depends(current_user),
) -> dict:
    query = db.query(Finding, Job.tool).join(Job, Finding.job_id == Job.id)
    if severity:
        if severity not in _SEVERITIES:
            raise HTTPException(status_code=400, detail="Unknown severity")
        query = query.filter(Finding.severity == severity)
    if tool:
        if tool not in ACTIONS:
            raise HTTPException(status_code=400, detail="Unknown tool")
        query = query.filter(Job.tool == tool)
    if q.strip():
        pattern = _like(q.strip())
        query = query.filter(
            or_(
                Finding.title.ilike(pattern, escape="\\"),
                Finding.target.ilike(pattern, escape="\\"),
                Finding.cve_id.ilike(pattern, escape="\\"),
            )
        )
    rows = query.order_by(Finding.created_at.desc()).limit(_limit(limit)).all()
    return {"findings": [present_finding(row, tool_name) for row, tool_name in rows]}


@router.get("/cves")
def list_cves(db: Session = Depends(get_db), _user: str = Depends(current_user)) -> dict:
    rows = db.query(CveRecord).order_by(CveRecord.cve_id.asc()).limit(200).all()
    return {"cves": [present_cve(row) for row in rows]}


@router.get("/cves/{cve_id}")
def get_cve(cve_id: str, db: Session = Depends(get_db), _user: str = Depends(current_user)) -> dict:
    if not _CVE_ID.match(cve_id.upper()):
        raise HTTPException(status_code=400, detail="CVE id must look like CVE-2021-23017.")
    row = db.get(CveRecord, cve_id.upper())
    if row is None:
        raise HTTPException(status_code=404, detail="No stored CVE. Run a lookup from the CVE page.")
    return present_cve(row)


@router.get("/audit")
def audit(limit: int = 200, db: Session = Depends(get_db), _user: str = Depends(current_user)) -> dict:
    rows = db.query(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(_limit(limit)).all()
    return {"events": [present_audit(row) for row in rows]}


@router.get("/health")
def health() -> dict:
    from app.util import PRODUCT, VERSION

    return {"status": "ok", "product": PRODUCT, "version": VERSION}
