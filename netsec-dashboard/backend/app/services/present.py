from __future__ import annotations

import json

from app.models import AuditEvent, CveRecord, Finding, Job, ScopeEntry
from app.util import iso


def present_scope(row: ScopeEntry) -> dict:
    return {
        "id": row.id,
        "kind": row.kind,
        "value": row.value,
        "label": row.label,
        "created_at": iso(row.created_at),
    }


def present_finding(row: Finding, tool: str = "") -> dict:
    return {
        "id": row.id,
        "job_id": row.job_id,
        "tool": tool,
        "kind": row.kind,
        "severity": row.severity,
        "title": row.title,
        "target": row.target,
        "port": row.port,
        "protocol": row.protocol,
        "service": row.service,
        "product": row.product,
        "version": row.version,
        "cpe": row.cpe,
        "cve_id": row.cve_id,
        "detail": row.detail,
        "result": row.result,
        "created_at": iso(row.created_at),
    }


def present_job(job: Job, *, detail: bool) -> dict:
    payload = {
        "id": job.id,
        "tool": job.tool,
        "action": job.action,
        "mode": job.mode,
        "status": job.status,
        "demo": job.demo,
        "summary": job.summary,
        "error": job.error,
        "created_by": job.created_by,
        "created_at": iso(job.created_at),
        "started_at": iso(job.started_at),
        "finished_at": iso(job.finished_at),
    }
    if not detail:
        return payload
    try:
        params = json.loads(job.params_json or "{}")
    except json.JSONDecodeError:
        params = {}
    try:
        extra = json.loads(job.extra_json or "{}")
    except json.JSONDecodeError:
        extra = {}
    try:
        snapshot = json.loads(job.scope_snapshot or "[]")
    except json.JSONDecodeError:
        snapshot = []
    payload.update(
        {
            "params": params,
            "scope_snapshot": snapshot,
            "raw_output": job.raw_output,
            "extra": extra,
            "findings": [present_finding(item, job.tool) for item in job.findings],
        }
    )
    return payload


def present_audit(row: AuditEvent) -> dict:
    return {
        "id": row.id,
        "created_at": iso(row.created_at),
        "actor": row.actor,
        "action": row.action,
        "target": row.target,
        "outcome": row.outcome,
        "detail": row.detail,
        "job_id": row.job_id,
    }


def present_cve(row: CveRecord) -> dict:
    try:
        references = json.loads(row.references_json or "[]")
    except json.JSONDecodeError:
        references = []
    safe_refs = [ref for ref in references if isinstance(ref, str) and ref.startswith("https://")]
    return {
        "cve_id": row.cve_id,
        "severity": row.severity,
        "score": row.score,
        "description": row.description,
        "references": safe_refs,
        "cpe": row.cpe,
        "published": row.published,
        "source": row.source,
        "fetched_at": iso(row.fetched_at),
    }
