from __future__ import annotations

import re
import time
from urllib.parse import urlsplit

import httpx

from app.adapters.base import Adapter, AdapterResult, FindingDraft, ToolStatus
from app.adapters.demo_samples import demo_banner, demo_nessus
from app.config import get_settings
from app.scope import ScopeError, ScopeItem, assert_in_scope, canonical_target

INSTALL_HINT = (
    "Nessus API credentials are not configured.\n"
    "Set NESSUS_URL (for example https://scanner:8834), NESSUS_ACCESS_KEY, and NESSUS_SECRET_KEY.\n"
    "Create the keys in Nessus under Settings → My Account → API Keys. "
    "Do not put them in the browser or in a job parameter.\n"
    "NESSUS_VERIFY_TLS defaults to true. Set it to false only for a lab scanner with a self-signed certificate.\n"
    "A live launch reads the scan's configured targets and refuses the launch if any of them sit outside the saved scope. "
    "Credentialed checks and brute-force options are not exposed."
)

_TARGET_KEYS = {"text_targets", "targets", "target"}
_SEVERITY = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}


def nessus_base(url: str) -> str:
    raw = (url or "").strip().rstrip("/")
    parts = urlsplit(raw)
    if parts.scheme not in {"https", "http"} or not parts.hostname:
        raise ValueError("NESSUS_URL must be an http(s) URL with a host, for example https://127.0.0.1:8834")
    if parts.username or parts.password:
        raise ValueError("NESSUS_URL must not contain credentials. Use the API key environment variables.")
    if parts.path not in {"", "/"} or parts.query or parts.fragment:
        raise ValueError("NESSUS_URL must be the scanner origin only, without a path or query.")
    host = parts.hostname
    if ":" in host:
        host = f"[{host}]"
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{host}{port}"


def _configured() -> tuple[bool, str]:
    settings = get_settings()
    if not (settings.nessus_url and settings.nessus_access_key and settings.nessus_secret_key):
        return False, ""
    try:
        return True, nessus_base(settings.nessus_url)
    except ValueError:
        return False, ""


def extract_nessus_targets(payload: object) -> list[str]:
    found: list[str] = []

    def walk(node: object) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if str(key).lower() in _TARGET_KEYS and isinstance(value, str):
                    found.append(value)
                else:
                    walk(value)
            ident = str(node.get("id", "")).lower()
            if ident in _TARGET_KEYS:
                for field in ("default", "value"):
                    if isinstance(node.get(field), str):
                        found.append(str(node[field]))
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(payload)
    tokens: list[str] = []
    for chunk in found:
        for part in re.split(r"[\s,]+", chunk.strip()):
            if not part:
                continue
            try:
                tokens.append(canonical_target(part))
            except ValueError:
                continue
    ordered: list[str] = []
    for token in tokens:
        if token not in ordered:
            ordered.append(token)
    return ordered


class NessusAdapter(Adapter):
    name = "nessus"
    label = "Nessus"
    blurb = "Launch an existing scan, read its status, and import a report through the Nessus API. Keys stay in the server environment."
    install_hint = INSTALL_HINT

    def status(self) -> ToolStatus:
        ok, base = _configured()
        if not ok:
            return ToolStatus(self.name, self.label, False, "Nessus URL or API keys are not set.", self.install_hint)
        settings = get_settings()
        try:
            with httpx.Client(timeout=2.0, verify=settings.nessus_verify_tls, follow_redirects=False) as client:
                response = client.get(base + "/server/status", headers=_headers())
            if response.status_code in {401, 403}:
                detail = f"{base} is reachable, but the API keys were rejected."
                return ToolStatus(self.name, self.label, False, detail, self.install_hint)
            if response.status_code >= 400:
                return ToolStatus(self.name, self.label, False, f"{base} returned HTTP {response.status_code}.", self.install_hint)
        except httpx.HTTPError:
            return ToolStatus(self.name, self.label, False, f"Could not reach {base}.", self.install_hint)
        return ToolStatus(self.name, self.label, True, f"Nessus at {base} answered.", self.install_hint)

    def run(self, action: str, params: dict, entries: list[ScopeItem], mode: str) -> AdapterResult:
        targets = list(params.get("targets") or [])
        if mode == "demo":
            raw, findings, extra = demo_nessus(targets, action)
            return AdapterResult(
                True,
                True,
                f"Demo Nessus {action}. No scanner was contacted.",
                raw_output=demo_banner() + raw,
                findings=findings if action == "report" else [],
                extra=extra,
            )
        ok, base = _configured()
        if not ok:
            return AdapterResult(False, False, "Nessus is not configured.", error=self.install_hint, raw_output=self.install_hint)
        try:
            scan = self._get_scan(base, str(params.get("scan_id")))
            remote = extract_nessus_targets(scan)
            if not remote:
                raise ScopeError(
                    "Nessus did not report scan targets. Refusing to launch or import a scan whose scope cannot be verified."
                )
            assert_in_scope(remote, entries, resolve=True)
            if action == "launch":
                return self._launch(base, str(params.get("scan_id")), remote)
            if action == "status":
                info = scan.get("info") if isinstance(scan, dict) else {}
                status = ""
                if isinstance(info, dict):
                    status = str(info.get("status") or "")
                return AdapterResult(
                    True,
                    False,
                    f"Nessus scan {params.get('scan_id')} is {status or 'unknown'}.",
                    raw_output=f"scan_id={params.get('scan_id')}\nstatus={status}\ntargets={', '.join(remote)}\n",
                    extra={"nessus_scan_id": str(params.get("scan_id")), "nessus_status": status, "remote_hosts": remote},
                )
            if action == "report":
                return self._report(base, str(params.get("scan_id")), remote)
        except ScopeError as exc:
            return AdapterResult(False, False, "Nessus target is outside the authorized scope.", error=str(exc))
        except httpx.HTTPStatusError as exc:
            code = exc.response.status_code
            if code in {401, 403}:
                message = "Nessus rejected the API keys."
            else:
                message = f"Nessus returned HTTP {code}."
            return AdapterResult(False, False, "Nessus request failed.", error=message)
        except httpx.HTTPError:
            return AdapterResult(False, False, "Nessus request failed.", error=f"Could not reach Nessus at {base}.")
        except ValueError as exc:
            return AdapterResult(False, False, "Nessus configuration was rejected.", error=str(exc))
        return AdapterResult(False, False, "Unknown Nessus action.", error=f"Unknown action: {action}")

    def _request(self, method: str, url: str, **kwargs) -> httpx.Response:
        settings = get_settings()
        with httpx.Client(timeout=30.0, verify=settings.nessus_verify_tls, follow_redirects=False, headers=_headers()) as client:
            response = client.request(method, url, **kwargs)
            response.raise_for_status()
            response.read()
            return response

    def _get_scan(self, base: str, scan_id: str) -> dict:
        response = self._request("GET", f"{base}/scans/{scan_id}")
        data = response.json()
        if not isinstance(data, dict):
            raise ValueError("Nessus returned an unexpected scan document.")
        return data

    def _launch(self, base: str, scan_id: str, remote: list[str]) -> AdapterResult:
        response = self._request("POST", f"{base}/scans/{scan_id}/launch")
        body = response.json() if response.content else {}
        uuid = body.get("scan_uuid", "") if isinstance(body, dict) else ""
        return AdapterResult(
            True,
            False,
            f"Nessus scan {scan_id} launch requested.",
            raw_output=f"scan_id={scan_id}\nscan_uuid={uuid}\ntargets={', '.join(remote)}\n",
            extra={"nessus_scan_id": scan_id, "scan_uuid": uuid, "remote_hosts": remote},
        )

    def _report(self, base: str, scan_id: str, remote: list[str]) -> AdapterResult:
        exported = self._request("POST", f"{base}/scans/{scan_id}/export", json={"format": "nessus"})
        file_id = ""
        if exported.content:
            body = exported.json()
            if isinstance(body, dict):
                file_id = str(body.get("file") or "")
        ready = False
        if file_id:
            for attempt in range(3):
                status = self._request("GET", f"{base}/scans/{scan_id}/export/{file_id}/status")
                if "ready" in (status.text or "").lower():
                    ready = True
                    break
                if attempt < 2:
                    time.sleep(1)
        if not ready:
            return AdapterResult(
                True,
                False,
                "Nessus export is still running. Request the report again in a moment.",
                raw_output=f"scan_id={scan_id}\nfile_id={file_id}\nstatus=exporting\ntargets={', '.join(remote)}\n",
                extra={"nessus_scan_id": scan_id, "file_id": file_id, "remote_hosts": remote},
            )
        download = self._request("GET", f"{base}/scans/{scan_id}/export/{file_id}/download")
        text = download.text[:400_000]
        findings = _parse_nessus_xml(text)
        return AdapterResult(
            True,
            False,
            f"Nessus report for scan {scan_id}: {len(findings)} item(s).",
            raw_output=text,
            findings=findings,
            extra={"nessus_scan_id": scan_id, "file_id": file_id, "remote_hosts": remote},
        )


def _headers() -> dict[str, str]:
    settings = get_settings()
    access = settings.nessus_access_key
    secret = settings.nessus_secret_key
    if any(char in access + secret for char in "\r\n"):
        raise ValueError("Nessus API keys contain a newline.")
    return {
        "X-ApiKeys": f"accessKey={access}; secretKey={secret}",
        "Accept": "application/json",
    }


def _parse_nessus_xml(text: str) -> list[FindingDraft]:
    if "<Report" not in text and "<NessusClientData" not in text:
        return []
    import xml.etree.ElementTree as ET

    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return []
    findings: list[FindingDraft] = []
    for host in root.iter():
        if _local(host.tag) != "ReportHost":
            continue
        name = host.get("name") or ""
        for item in host:
            if _local(item.tag) != "ReportItem":
                continue
            title = item.get("pluginName") or "Nessus result"
            try:
                port = int(item.get("port") or 0) or None
            except ValueError:
                port = None
            severity = _SEVERITY.get(int(item.get("severity") or 0), "info") if str(item.get("severity") or "0").isdigit() else "info"
            description = ""
            cve_id = ""
            risk = ""
            for child in item:
                local = _local(child.tag)
                if local == "description" and child.text:
                    description = child.text.strip()
                elif local == "cve" and child.text:
                    cve_id = child.text.strip().upper()
                elif local == "risk_factor" and child.text:
                    risk = child.text.strip().lower()
            if risk in {"critical", "high", "medium", "low", "info"}:
                severity = "info" if risk == "none" else risk
            findings.append(
                FindingDraft(
                    kind="vuln",
                    severity=severity,
                    title=title[:300],
                    target=name,
                    port=port,
                    protocol=(item.get("protocol") or "")[:16],
                    service=(item.get("svc_name") or "")[:80],
                    cve_id=cve_id[:32],
                    detail=(description or "Nessus report item.")[:800],
                    result="observed",
                )
            )
            if len(findings) >= 200:
                return findings
    return findings


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]
