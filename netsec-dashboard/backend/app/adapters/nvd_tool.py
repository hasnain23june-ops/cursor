from __future__ import annotations

import httpx

from app.adapters.base import Adapter, AdapterResult, FindingDraft, ToolStatus
from app.adapters.demo_samples import demo_banner, match_demo_cves
from app.config import get_settings

INSTALL_HINT = (
    "The NVD client is ready. Live lookups call https://services.nvd.nist.gov/rest/json/cves/2.0.\n"
    "NVD_API_KEY is optional and raises the public rate limit. "
    "Request one at https://nvd.nist.gov/developers/request-an-api-key.\n"
    "Without a key, NVD may throttle requests. Demo mode answers from the offline sample library."
)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def parse_nvd_payload(payload: dict) -> list[dict]:
    records = []
    for item in (payload.get("vulnerabilities") or [])[:10]:
        cve = item.get("cve") or {}
        cve_id = str(cve.get("id") or "")
        if not cve_id.startswith("CVE-"):
            continue
        description = ""
        for entry in cve.get("descriptions") or []:
            if entry.get("lang") == "en" and entry.get("value"):
                description = str(entry["value"])
                break
        score, severity = _cvss(cve.get("metrics") or {})
        references = []
        for ref in cve.get("references") or []:
            url = str(ref.get("url") or "")
            if url.startswith("https://") and url not in references:
                references.append(url)
            if len(references) >= 8:
                break
        records.append(
            {
                "cve_id": cve_id,
                "severity": severity or "UNKNOWN",
                "score": "" if score is None else str(score),
                "description": description[:2000],
                "references": references,
                "published": str(cve.get("published") or ""),
                "cpe": "",
                "source": "nvd",
            }
        )
    return records


def _cvss(metrics: dict) -> tuple[object, str]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        rows = metrics.get(key) or []
        if not rows:
            continue
        data = rows[0].get("cvssData") or {}
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or rows[0].get("baseSeverity") or ""
        return score, str(severity).upper()
    return None, "UNKNOWN"


class NvdAdapter(Adapter):
    name = "nvd"
    label = "NVD"
    blurb = "Look up public CVE records by keyword, CPE, or CVE id using NVD API 2.0."
    install_hint = INSTALL_HINT

    def status(self) -> ToolStatus:
        key = "An NVD API key is set." if get_settings().nvd_api_key else "No NVD API key is set; the public rate limit applies."
        return ToolStatus(self.name, self.label, True, f"Client ready. {key}", self.install_hint)

    def run(self, action: str, params: dict, entries: list, mode: str) -> AdapterResult:
        del entries
        if action != "lookup":
            return AdapterResult(False, False, "Unknown NVD action.", error="NVD supports lookup only.")
        keyword = str(params.get("keyword") or "")
        cpe = str(params.get("cpe") or "")
        cve_id = str(params.get("cve_id") or "")
        if mode == "demo":
            rows = match_demo_cves(keyword, cpe, cve_id)
            findings = [_finding(row, demo=True) for row in rows]
            lines = [f"{row['cve_id']} {row['severity']} {row['score']}" for row in rows]
            return AdapterResult(
                True,
                True,
                f"Demo NVD library, {len(rows)} record(s). No request was sent.",
                raw_output=demo_banner() + "\n".join(lines) + "\n",
                findings=findings,
                extra={"cves": rows},
            )
        query: dict[str, str | int] = {"resultsPerPage": 10}
        if cve_id:
            query["cveId"] = cve_id
        elif cpe:
            query["cpeName"] = cpe
        else:
            query["keywordSearch"] = keyword
        headers = {"User-Agent": "Meridian-Lab-Console/1.0"}
        api_key = get_settings().nvd_api_key
        if api_key:
            headers["apiKey"] = api_key
        try:
            response = httpx.get(NVD_URL, params=query, headers=headers, timeout=30.0, follow_redirects=False)
        except httpx.HTTPError:
            return AdapterResult(
                False,
                False,
                "NVD lookup failed.",
                error="Could not reach the NVD API. Check outbound network access, or run a demo lookup.",
            )
        if response.status_code == 429:
            return AdapterResult(
                False,
                False,
                "NVD rate limit reached.",
                error="NVD returned HTTP 429. Set NVD_API_KEY or wait, then try again. A demo lookup does not call NVD.",
            )
        if response.status_code >= 400:
            return AdapterResult(
                False,
                False,
                "NVD lookup failed.",
                error=f"NVD returned HTTP {response.status_code}.",
            )
        try:
            payload = response.json()
        except ValueError:
            return AdapterResult(False, False, "NVD lookup failed.", error="NVD did not return JSON.")
        if not isinstance(payload, dict):
            return AdapterResult(False, False, "NVD lookup failed.", error="NVD returned an unexpected document.")
        rows = parse_nvd_payload(payload)
        if cpe:
            for row in rows:
                row["cpe"] = cpe
        findings = [_finding(row, demo=False) for row in rows]
        lines = [f"{row['cve_id']} {row['severity']} {row['score']}" for row in rows]
        return AdapterResult(
            True,
            False,
            f"NVD returned {len(rows)} CVE record(s).",
            raw_output="\n".join(lines) + ("\n" if lines else "No matching CVEs.\n"),
            findings=findings,
            extra={"cves": rows},
        )


def _finding(row: dict, *, demo: bool) -> FindingDraft:
    return FindingDraft(
        kind="cve",
        severity=_severity(row.get("severity") or ""),
        title=f"{row['cve_id']} ({row.get('severity') or 'UNKNOWN'} {row.get('score') or ''})".strip(),
        cve_id=row["cve_id"],
        cpe=row.get("cpe") or "",
        detail=("Sample record. " if demo else "") + (row.get("description") or ""),
        result="demo" if demo else "nvd",
    )


def _severity(value: str) -> str:
    lowered = value.lower()
    if lowered in {"critical", "high", "medium", "low", "info"}:
        return lowered
    return "info"
