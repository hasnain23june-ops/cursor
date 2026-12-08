from __future__ import annotations

import json
from datetime import timedelta

from sqlalchemy.orm import Session

from app.adapters.demo_samples import (
    DEMO_CVES,
    demo_banner,
    demo_greenbone,
    demo_nessus,
    demo_netdiscover_text,
    demo_nmap_xml,
    demo_oscap,
    demo_packets,
)
from app.adapters.netdiscover_tool import parse_netdiscover
from app.adapters.nmap_tool import correlation_hints, parse_nmap_xml
from app.models import AuditEvent, CveRecord, Finding, Job, ScopeEntry
from app.util import utcnow


def seed_if_empty(db: Session) -> None:
    if db.query(ScopeEntry).count() or db.query(Job).count():
        return
    now = utcnow()
    scopes = [
        ("scope_lab_servers", "cidr", "10.10.10.0/24", "Lab servers", 80),
        ("scope_lab_users", "cidr", "10.10.20.0/24", "Lab workstations", 70),
        ("scope_jump", "host", "192.168.56.10", "Hypervisor jump host", 60),
    ]
    for ident, kind, value, label, minutes in scopes:
        db.add(
            ScopeEntry(
                id=ident,
                kind=kind,
                value=value,
                label=label,
                created_at=now - timedelta(minutes=minutes),
            )
        )

    _cves(db, now)
    discover = _nmap_job(
        db,
        "job_seed_discover",
        "discover",
        ["10.10.10.0/24", "192.168.56.10"],
        now - timedelta(minutes=50),
    )
    scan = _nmap_job(
        db,
        "job_seed_scan",
        "scan",
        ["10.10.10.5", "10.10.10.12"],
        now - timedelta(minutes=42),
        ports="22,80,443,139,445,3389",
    )
    net = _netdiscover_job(db, now - timedelta(minutes=36))
    capture = _tshark_job(db, now - timedelta(minutes=28))
    greenbone = _greenbone_job(db, now - timedelta(minutes=22))
    nessus = _nessus_job(db, now - timedelta(minutes=16))
    oscap = _oscap_job(db, now - timedelta(minutes=11))
    nvd = _nvd_job(db, now - timedelta(minutes=7))
    refused = _refused_job(db, now - timedelta(minutes=3))

    events = [
        (80, "scope.add", "10.10.10.0/24", "recorded", "Sample history. Lab servers VLAN was saved. No traffic was sent."),
        (70, "scope.add", "10.10.20.0/24", "recorded", "Sample history. Lab workstations VLAN was saved."),
        (60, "scope.add", "192.168.56.10", "recorded", "Sample history. Jump host was saved."),
        (50, "job.finish", "10.10.10.0/24", "succeeded", "Sample nmap discovery.", discover.id),
        (42, "job.finish", "10.10.10.5, 10.10.10.12", "succeeded", "Sample nmap service scan.", scan.id),
        (36, "job.finish", "10.10.10.0/24", "succeeded", "Sample netdiscover result.", net.id),
        (28, "job.finish", "10.10.10.0/24", "succeeded", "Sample tshark capture.", capture.id),
        (22, "job.finish", "10.10.10.5", "succeeded", "Sample Greenbone task.", greenbone.id),
        (16, "job.finish", "10.10.10.5", "succeeded", "Sample Nessus report.", nessus.id),
        (11, "job.finish", "cis_level1_server", "succeeded", "Sample OpenSCAP evaluation.", oscap.id),
        (7, "job.finish", "nginx", "succeeded", "Sample NVD lookup.", nvd.id),
        (3, "job.refused", "8.8.8.8", "refused", "Sample refusal. 8.8.8.8 was outside the saved scope. No probe was sent.", refused.id),
    ]
    for item in events:
        minutes, action, target, outcome, detail = item[:5]
        job_id = item[5] if len(item) > 5 else ""
        db.add(
            AuditEvent(
                id=f"aud_seed_{minutes}",
                created_at=now - timedelta(minutes=minutes),
                actor="admin",
                action=action,
                target=target,
                outcome=outcome,
                detail=detail,
                job_id=job_id,
            )
        )
    db.commit()


def _cves(db: Session, now) -> None:
    for row in DEMO_CVES:
        db.add(
            CveRecord(
                cve_id=row["cve_id"],
                severity=row["severity"],
                score=row["score"],
                description=row["description"],
                references_json=json.dumps(row["references"]),
                cpe=row["cpe"],
                published=row["published"],
                source="demo",
                fetched_at=now - timedelta(minutes=8),
            )
        )


def _add_findings(db: Session, job: Job, drafts, when) -> None:
    for draft in drafts:
        item = draft.normalized()
        db.add(
            Finding(
                id=f"fnd_{job.id}_{len(job.findings) if False else draft.title[:12]}",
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
                created_at=when,
            )
        )


def _job(db: Session, **kwargs) -> Job:
    job = Job(**kwargs)
    db.add(job)
    return job


def _nmap_job(db: Session, ident: str, action: str, targets: list[str], when, ports: str | None = None) -> Job:
    xml_text = demo_nmap_xml(action, targets)
    hosts, findings, summary = parse_nmap_xml(xml_text)
    findings.extend(correlation_hints(findings))
    params = {"targets": targets}
    if ports:
        params["ports"] = ports
    job = _job(
        db,
        id=ident,
        tool="nmap",
        action=action,
        mode="demo",
        status="succeeded",
        demo=True,
        params_json=json.dumps(params),
        scope_snapshot=json.dumps(["10.10.10.0/24", "10.10.20.0/24", "192.168.56.10"]),
        summary="Demo sample. " + summary,
        raw_output=demo_banner() + xml_text,
        error="",
        extra_json=json.dumps({"hosts": hosts}),
        created_by="admin",
        created_at=when,
        started_at=when,
        finished_at=when + timedelta(seconds=2),
    )
    _remember_findings(db, job, findings, when)
    return job


def _remember_findings(db: Session, job: Job, findings, when) -> None:
    seen: set[str] = set()
    for index, draft in enumerate(findings):
        item = draft.normalized()
        ident = f"fnd_{job.id[-6:]}_{index}"
        if ident in seen:
            continue
        seen.add(ident)
        db.add(
            Finding(
                id=ident,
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
                created_at=when,
            )
        )


def _netdiscover_job(db: Session, when) -> Job:
    text = demo_netdiscover_text(["10.10.10.1", "10.10.10.5", "10.10.10.12"])
    rows = parse_netdiscover(text)
    job = _job(
        db,
        id="job_seed_net",
        tool="netdiscover",
        action="active",
        mode="demo",
        status="succeeded",
        demo=True,
        params_json=json.dumps({"targets": ["10.10.10.0/24"], "count": 5}),
        scope_snapshot=json.dumps(["10.10.10.0/24", "10.10.20.0/24", "192.168.56.10"]),
        summary=f"Demo sample. {len(rows)} in-scope host(s).",
        raw_output=demo_banner() + text,
        error="",
        extra_json=json.dumps({"hosts": rows, "dropped_out_of_scope": 0}),
        created_by="admin",
        created_at=when,
        started_at=when,
        finished_at=when + timedelta(seconds=2),
    )
    from app.adapters.base import FindingDraft

    drafts = [
        FindingDraft(
            kind="discovery",
            severity="info",
            title=f"Discovered {row['ip']}",
            target=row["ip"],
            detail=f"MAC {row['mac']} · {row['vendor']}",
            result="in-scope",
        )
        for row in rows
    ]
    _remember_findings(db, job, drafts, when)
    return job


def _tshark_job(db: Session, when) -> Job:
    packets, protocols = demo_packets(["10.10.10.0/24"])
    body = "\n".join(f"{p['n']}\t{p['src']} -> {p['dst']}\t{p['info']}" for p in packets)
    job = _job(
        db,
        id="job_seed_tshark",
        tool="tshark",
        action="capture",
        mode="demo",
        status="succeeded",
        demo=True,
        params_json=json.dumps(
            {"targets": ["10.10.10.0/24"], "interface": "eth0", "duration": 10, "packet_limit": 200}
        ),
        scope_snapshot=json.dumps(["10.10.10.0/24", "10.10.20.0/24", "192.168.56.10"]),
        summary=f"Demo capture, {len(packets)} sample packet(s) on eth0.",
        raw_output=demo_banner() + "tshark -i eth0 -f 'net 10.10.10.0/24' (sample)\n" + body + "\n",
        error="",
        extra_json=json.dumps(
            {"packets": packets, "protocols": protocols, "filter": "net 10.10.10.0/24", "interface": "eth0"}
        ),
        created_by="admin",
        created_at=when,
        started_at=when,
        finished_at=when + timedelta(seconds=10),
    )
    from app.adapters.base import FindingDraft

    _remember_findings(
        db,
        job,
        [
            FindingDraft(
                kind="capture",
                severity="info",
                title="Sample capture on eth0",
                detail="No interface was opened. Packet rows are a sample limited to 10.10.10.0/24.",
                result="complete",
            )
        ],
        when,
    )
    return job


def _greenbone_job(db: Session, when) -> Job:
    raw, findings, extra = demo_greenbone(["10.10.10.5", "10.10.10.12"])
    job = _job(
        db,
        id="job_seed_gvm",
        tool="greenbone",
        action="report",
        mode="demo",
        status="succeeded",
        demo=True,
        params_json=json.dumps({"targets": ["10.10.10.5", "10.10.10.12"], "task_id": "demo-task-1001", "report_id": "demo-report-1001"}),
        scope_snapshot=json.dumps(["10.10.10.0/24", "10.10.20.0/24", "192.168.56.10"]),
        summary="Demo Greenbone report. No scanner was contacted.",
        raw_output=demo_banner() + raw,
        error="",
        extra_json=json.dumps(extra),
        created_by="admin",
        created_at=when,
        started_at=when,
        finished_at=when + timedelta(seconds=2),
    )
    _remember_findings(db, job, findings, when)
    return job


def _nessus_job(db: Session, when) -> Job:
    raw, findings, extra = demo_nessus(["10.10.10.5", "10.10.10.12"], "report")
    job = _job(
        db,
        id="job_seed_nessus",
        tool="nessus",
        action="report",
        mode="demo",
        status="succeeded",
        demo=True,
        params_json=json.dumps({"targets": ["10.10.10.5", "10.10.10.12"], "scan_id": "42"}),
        scope_snapshot=json.dumps(["10.10.10.0/24", "10.10.20.0/24", "192.168.56.10"]),
        summary="Demo Nessus report. No scanner was contacted.",
        raw_output=demo_banner() + raw,
        error="",
        extra_json=json.dumps(extra),
        created_by="admin",
        created_at=when,
        started_at=when,
        finished_at=when + timedelta(seconds=2),
    )
    _remember_findings(db, job, findings, when)
    return job


def _oscap_job(db: Session, when) -> Job:
    raw, findings, extra = demo_oscap("xccdf_org.ssgproject.content_profile_cis_level1_server")
    job = _job(
        db,
        id="job_seed_oscap",
        tool="oscap",
        action="eval",
        mode="demo",
        status="succeeded",
        demo=True,
        params_json=json.dumps(
            {"profile": "xccdf_org.ssgproject.content_profile_cis_level1_server", "benchmark": ""}
        ),
        scope_snapshot=json.dumps(["10.10.10.0/24", "10.10.20.0/24", "192.168.56.10"]),
        summary=f"Demo OpenSCAP: {extra['compliance']['pass']} pass, {extra['compliance']['fail']} fail.",
        raw_output=demo_banner() + raw,
        error="",
        extra_json=json.dumps(extra),
        created_by="admin",
        created_at=when,
        started_at=when,
        finished_at=when + timedelta(seconds=2),
    )
    _remember_findings(db, job, findings, when)
    return job


def _nvd_job(db: Session, when) -> Job:
    job = _job(
        db,
        id="job_seed_nvd",
        tool="nvd",
        action="lookup",
        mode="demo",
        status="succeeded",
        demo=True,
        params_json=json.dumps({"keyword": "nginx", "cpe": "", "cve_id": ""}),
        scope_snapshot=json.dumps(["10.10.10.0/24", "10.10.20.0/24", "192.168.56.10"]),
        summary="Demo NVD library. No request was sent.",
        raw_output=demo_banner() + "CVE-2021-23017 HIGH 7.7\nCVE-2023-44487 HIGH 7.5\n",
        error="",
        extra_json=json.dumps({"cves": ["CVE-2021-23017", "CVE-2023-44487"]}),
        created_by="admin",
        created_at=when,
        started_at=when,
        finished_at=when + timedelta(seconds=1),
    )
    from app.adapters.base import FindingDraft

    _remember_findings(
        db,
        job,
        [
            FindingDraft(
                kind="cve",
                severity="high",
                title="CVE-2021-23017 (HIGH 7.7)",
                cve_id="CVE-2021-23017",
                cpe="cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*",
                detail="Sample record. See the CVE page for the offline NVD summary.",
                result="demo",
            )
        ],
        when,
    )
    return job


def _refused_job(db: Session, when) -> Job:
    return _job(
        db,
        id="job_seed_refused",
        tool="nmap",
        action="scan",
        mode="live",
        status="refused",
        demo=False,
        params_json=json.dumps({"targets": ["8.8.8.8"], "ports": "22,80,443"}),
        scope_snapshot=json.dumps(["10.10.10.0/24", "10.10.20.0/24", "192.168.56.10"]),
        summary="Refused. Target is outside the authorized scope.",
        raw_output="",
        error="Outside authorized scope: 8.8.8.8",
        extra_json="{}",
        created_by="admin",
        created_at=when,
        started_at=when,
        finished_at=when,
    )
