from __future__ import annotations

import json
import logging
import threading

from sqlalchemy.orm import Session

from app.adapters import get_adapter
from app.adapters.base import FindingDraft
from app.models import AuditEvent, CveRecord, Finding, Job, ScopeEntry
from app.scope import ScopeError, ScopeItem, assert_in_scope
from app.security import scrub
from app.services.params import normalize_params
from app.util import MAX_OUTPUT, clip, iso, new_id, utcnow

log = logging.getLogger("meridian")

NEED_TARGETS = {
    ("nmap", "discover"),
    ("nmap", "scan"),
    ("netdiscover", "active"),
    ("tshark", "capture"),
    ("greenbone", "start"),
    ("greenbone", "status"),
    ("greenbone", "report"),
    ("nessus", "launch"),
    ("nessus", "status"),
    ("nessus", "report"),
}
MAX_RUNNING = 3


def scope_items(db: Session) -> list[ScopeItem]:
    rows = db.query(ScopeEntry).order_by(ScopeEntry.created_at.asc()).all()
    return [ScopeItem(kind=row.kind, value=row.value) for row in rows]


def enforce_job_scope(tool: str, action: str, params: dict, entries: list[ScopeItem]) -> None:
    key = (tool, action)
    if key in NEED_TARGETS:
        targets = list(params.get("targets") or [])
        if not targets:
            raise ScopeError("A target inside the authorized scope is required.")
        assert_in_scope(targets, entries, resolve=True)
        return
    if key == ("netdiscover", "passive") and not entries:
        raise ScopeError("Define an authorized scope before passive discovery.")


def write_audit(
    db: Session,
    *,
    actor: str,
    action: str,
    target: str,
    outcome: str,
    detail: str = "",
    job_id: str = "",
) -> None:
    db.add(
        AuditEvent(
            id=new_id("aud"),
            created_at=utcnow(),
            actor=actor[:128],
            action=action[:64],
            target=(target or "")[:400],
            outcome=outcome[:32],
            detail=clip(detail or "", 500),
            job_id=job_id,
        )
    )


def running_count(db: Session) -> int:
    return db.query(Job).filter(Job.status.in_(("queued", "running"))).count()


def new_job(
    *,
    tool: str,
    action: str,
    mode: str,
    params: dict,
    entries: list[ScopeItem],
    actor: str,
    status: str,
    summary: str = "",
    error: str = "",
) -> Job:
    now = utcnow()
    return Job(
        id=new_id("job"),
        tool=tool,
        action=action,
        mode=mode,
        status=status,
        demo=False,
        params_json=json.dumps(params),
        scope_snapshot=json.dumps([item.value for item in entries]),
        summary=summary,
        raw_output="",
        error=error,
        extra_json="{}",
        created_by=actor,
        created_at=now,
        started_at=now if status == "refused" else None,
        finished_at=now if status == "refused" else None,
    )


def schedule(job_id: str, *, inline: bool) -> None:
    if inline:
        execute_job(job_id)
        return
    if get_tool_of(job_id) == "tshark":
        from app.adapters.tshark_tool import CAPTURES

        CAPTURES.begin(job_id)
    threading.Thread(target=execute_job, args=(job_id,), daemon=True).start()


def get_tool_of(job_id: str) -> str:
    from app.db import SessionLocal

    db = SessionLocal()
    try:
        job = db.get(Job, job_id)
        return job.tool if job else ""
    finally:
        db.close()


def execute_job(job_id: str) -> None:
    from app.db import SessionLocal

    db = SessionLocal()
    try:
        job = db.get(Job, job_id)
        if job is None or job.status != "queued":
            return
        try:
            params = json.loads(job.params_json or "{}")
        except json.JSONDecodeError:
            params = {}
        entries = scope_items(db)
        try:
            enforce_job_scope(job.tool, job.action, params, entries)
        except ScopeError as exc:
            _finish_refused(db, job, str(exc))
            return
        except ValueError as exc:
            _finish_failed(db, job, str(exc))
            return
        job.status = "running"
        job.started_at = utcnow()
        db.commit()
        runtime = dict(params)
        runtime["_job_id"] = job.id
        try:
            result = get_adapter(job.tool).run(job.action, runtime, entries, mode=job.mode)
        except Exception:
            log.error("job %s adapter crashed (%s)", job.id, job.tool)
            _finish_failed(db, job, "The adapter stopped unexpectedly.")
            return
        job.demo = bool(result.demo)
        job.summary = scrub(clip(result.summary or "", 500))
        job.raw_output = scrub(clip(result.raw_output or "", MAX_OUTPUT))
        job.error = scrub(clip(result.error or "", 4000))
        job.extra_json = json.dumps(result.extra or {})
        job.finished_at = utcnow()
        job.status = "succeeded" if result.ok else "failed"
        if result.ok:
            _store_findings(db, job, result.findings)
            _store_cves(db, result.extra.get("cves") or [], demo=result.demo)
        write_audit(
            db,
            actor=job.created_by or "admin",
            action="job.finish",
            target=_target_label(params, job.tool),
            outcome=job.status,
            detail=job.summary or job.error,
            job_id=job.id,
        )
        db.commit()
        log.info("job %s %s %s -> %s", job.id, job.tool, job.action, job.status)
    finally:
        db.close()


def _finish_refused(db: Session, job: Job, message: str) -> None:
    job.status = "refused"
    job.error = message
    job.summary = "Refused. Target is outside the authorized scope."
    job.finished_at = utcnow()
    job.demo = False
    write_audit(
        db,
        actor=job.created_by or "admin",
        action="job.refused",
        target=message[:400],
        outcome="refused",
        detail=message,
        job_id=job.id,
    )
    db.commit()


def _finish_failed(db: Session, job: Job, message: str) -> None:
    job.status = "failed"
    job.error = scrub(message)[:4000]
    job.summary = "The job failed before the tool ran."
    job.finished_at = utcnow()
    write_audit(
        db,
        actor=job.created_by or "admin",
        action="job.finish",
        target=job.tool,
        outcome="failed",
        detail=job.error,
        job_id=job.id,
    )
    db.commit()


def _store_findings(db: Session, job: Job, drafts: list[FindingDraft]) -> None:
    now = utcnow()
    for draft in drafts[:400]:
        item = draft.normalized()
        db.add(
            Finding(
                id=new_id("fnd"),
                job_id=job.id,
                kind=item.kind[:32],
                severity=item.severity,
                title=item.title,
                target=item.target,
                port=item.port,
                protocol=(item.protocol or "")[:16],
                service=(item.service or "")[:80],
                product=(item.product or "")[:120],
                version=(item.version or "")[:80],
                cpe=item.cpe,
                cve_id=item.cve_id,
                detail=item.detail,
                result=(item.result or "")[:32],
                created_at=now,
            )
        )


def _store_cves(db: Session, rows: list, *, demo: bool) -> None:
    for row in rows:
        if not isinstance(row, dict) or not str(row.get("cve_id") or "").startswith("CVE-"):
            continue
        cve_id = str(row["cve_id"])[:32]
        source = "demo" if demo else str(row.get("source") or "nvd")
        existing = db.get(CveRecord, cve_id)
        if existing is not None and existing.source == "nvd" and source == "demo":
            continue
        references = [
            ref for ref in (row.get("references") or []) if isinstance(ref, str) and ref.startswith("https://")
        ][:8]
        payload = dict(
            severity=str(row.get("severity") or "UNKNOWN")[:16],
            score=str(row.get("score") or "")[:16],
            description=str(row.get("description") or "")[:4000],
            references_json=json.dumps(references),
            cpe=str(row.get("cpe") or "")[:240],
            published=str(row.get("published") or "")[:40],
            source=source[:16],
            fetched_at=utcnow(),
        )
        if existing is None:
            db.add(CveRecord(cve_id=cve_id, **payload))
        else:
            for key, value in payload.items():
                setattr(existing, key, value)


def _target_label(params: dict, tool: str) -> str:
    targets = params.get("targets") or []
    if isinstance(targets, list) and targets:
        return ", ".join(str(item) for item in targets)[:400]
    if params.get("cve_id"):
        return str(params["cve_id"])
    if params.get("keyword"):
        return str(params["keyword"])[:400]
    if params.get("profile"):
        return str(params["profile"])[:400]
    return tool


def prepare_params(tool: str, action: str, params: dict) -> dict:
    return normalize_params(tool, action, params)


def job_created_at(job: Job) -> str:
    return iso(job.created_at) or ""
