from __future__ import annotations

import socket
import ssl
import xml.etree.ElementTree as ET

from app.adapters.base import Adapter, AdapterResult, FindingDraft, ToolStatus
from app.adapters.demo_samples import demo_banner, demo_greenbone
from app.config import get_settings
from app.scope import ScopeError, ScopeItem, assert_in_scope, canonical_target

INSTALL_HINT = (
    "Greenbone Management Protocol is not configured or not reachable.\n"
    "Set GVM_HOST, GVM_PORT (default 9390), GVM_USERNAME, and GVM_PASSWORD.\n"
    "Lab scanners often use a self-signed certificate. TLS is verified by default. "
    "Set GVM_TLS_VERIFY=false only for a scanner you trust.\n"
    "Optional GVM_PORT_LIST_ID and GVM_CONFIG_ID override the built-in IANA TCP port list "
    "and the Full and fast scan config.\n"
    "On Kali, install and start Greenbone (gvmd / gvm-setup) before a live run. "
    "This client speaks GMP directly; python-gvm is not required."
)

_THREAT = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "log": "info",
    "info": "info",
}


class GmpError(Exception):
    pass


def _configured() -> bool:
    settings = get_settings()
    return bool(settings.gvm_host and settings.gvm_username and settings.gvm_password)


class GmpClient:
    """Minimal GMP client: one TLS session, authenticate, then XML commands."""

    def __init__(self) -> None:
        settings = get_settings()
        self.host = settings.gvm_host.strip()
        self.port = settings.gvm_port
        self.username = settings.gvm_username
        self.password = settings.gvm_password
        self.verify = settings.gvm_tls_verify
        self.timeout = 25

    def transact(self, commands: list[ET.Element]) -> list[ET.Element]:
        sock = self._connect()
        try:
            self._send(sock, _auth(self.username, self.password))
            auth = self._read(sock)
            status = str(auth.get("status", ""))
            if not status.startswith("2"):
                text = auth.get("status_text") or "authentication failed"
                raise GmpError(f"Greenbone authentication failed: {text}")
            responses = []
            for command in commands:
                self._send(sock, command)
                responses.append(self._read(sock))
            return responses
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _connect(self) -> ssl.SSLSocket:
        context = ssl.create_default_context()
        if not self.verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        try:
            raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
        except OSError as exc:
            raise GmpError(f"Could not connect to Greenbone at {self.host}:{self.port} ({exc.__class__.__name__}).") from exc
        try:
            tls = context.wrap_socket(raw, server_hostname=self.host if self.verify else None)
        except ssl.SSLError as exc:
            raw.close()
            raise GmpError(
                "TLS verification failed talking to Greenbone. "
                "For a lab scanner with a self-signed certificate, set GVM_TLS_VERIFY=false."
            ) from exc
        tls.settimeout(self.timeout)
        return tls

    def _send(self, sock: ssl.SSLSocket, element: ET.Element) -> None:
        payload = ET.tostring(element, encoding="utf-8", xml_declaration=True)
        sock.sendall(payload)

    def _read(self, sock: ssl.SSLSocket, limit: int = 5_000_000) -> ET.Element:
        buf = b""
        while True:
            try:
                chunk = sock.recv(8192)
            except TimeoutError as exc:
                raise GmpError("Greenbone did not finish a response before the timeout.") from exc
            if not chunk:
                break
            buf += chunk
            if len(buf) > limit:
                raise GmpError("Greenbone response exceeded the size limit.")
            try:
                return ET.fromstring(buf)
            except ET.ParseError:
                continue
        raise GmpError("Greenbone closed the connection before a complete response.")


def _auth(username: str, password: str) -> ET.Element:
    root = ET.Element("authenticate")
    creds = ET.SubElement(root, "credentials")
    ET.SubElement(creds, "username").text = username
    ET.SubElement(creds, "password").text = password
    return root


def _ok(element: ET.Element) -> None:
    status = str(element.get("status", ""))
    if status and not status.startswith("2"):
        raise GmpError(element.get("status_text") or f"Greenbone returned status {status}.")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def extract_gvm_hosts(element: ET.Element) -> list[str]:
    found: list[str] = []
    for node in element.iter():
        if _local(node.tag) in {"hosts", "host"} and node.text and node.text.strip():
            found.append(node.text.strip())
    tokens: list[str] = []
    for chunk in found:
        for part in chunk.replace(";", ",").split(","):
            part = part.strip()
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


def _findings_from_report(element: ET.Element) -> list[FindingDraft]:
    findings: list[FindingDraft] = []
    for node in element.iter():
        if _local(node.tag) != "result":
            continue
        name = ""
        host = ""
        port = ""
        threat = "info"
        description = ""
        cves: list[str] = []
        for child in node.iter():
            local = _local(child.tag)
            text = (child.text or "").strip()
            if local == "name" and text and not name:
                name = text
            elif local == "host" and text and not host:
                host = text
            elif local == "port" and text and not port:
                port = text
            elif local == "threat" and text:
                threat = text
            elif local == "description" and text and not description:
                description = text
            elif local == "cve" and text.upper().startswith("CVE-"):
                cves.append(text.upper())
        if not name:
            continue
        number: int | None = None
        protocol = ""
        if "/" in port:
            left, protocol = port.split("/", 1)
            if left.isdigit():
                number = int(left)
        elif port.isdigit():
            number = int(port)
        findings.append(
            FindingDraft(
                kind="vuln",
                severity=_THREAT.get(threat.lower(), "info"),
                title=name[:300],
                target=host[:255],
                port=number,
                protocol=protocol[:16],
                cve_id=cves[0] if cves else "",
                detail=description[:800] or "Greenbone result.",
                result="observed",
            )
        )
        if len(findings) >= 200:
            break
    return findings


def _task_status(element: ET.Element) -> str:
    for node in element.iter():
        if _local(node.tag) == "status" and (node.text or "").strip():
            return node.text.strip()
    return element.get("status_text") or "unknown"


class GreenboneAdapter(Adapter):
    name = "greenbone"
    label = "Greenbone Vulnerability Management"
    blurb = "Create, start, and read a vulnerability task through the Greenbone Management Protocol when a scanner is reachable."
    install_hint = INSTALL_HINT

    def status(self) -> ToolStatus:
        if not _configured():
            return ToolStatus(self.name, self.label, False, "GVM host or credentials are not set.", self.install_hint)
        settings = get_settings()
        try:
            sock = socket.create_connection((settings.gvm_host, settings.gvm_port), timeout=0.8)
            sock.close()
        except OSError:
            return ToolStatus(
                self.name,
                self.label,
                False,
                f"Nothing accepted a connection on {settings.gvm_host}:{settings.gvm_port}.",
                self.install_hint,
            )
        return ToolStatus(
            self.name,
            self.label,
            True,
            f"GMP port {settings.gvm_host}:{settings.gvm_port} accepted a connection. Credentials are checked when a job runs.",
            self.install_hint,
        )

    def run(self, action: str, params: dict, entries: list[ScopeItem], mode: str) -> AdapterResult:
        targets = list(params.get("targets") or [])
        if mode == "demo":
            raw, findings, extra = demo_greenbone(targets)
            return AdapterResult(
                True,
                True,
                f"Demo Greenbone {action}. No scanner was contacted.",
                raw_output=demo_banner() + raw,
                findings=findings if action != "status" else [],
                extra=extra,
            )
        if not _configured():
            return AdapterResult(False, False, "Greenbone is not configured.", error=self.install_hint, raw_output=self.install_hint)
        try:
            if action == "start":
                return self._start(params, targets)
            if action == "status":
                return self._status(params, entries)
            if action == "report":
                return self._report(params, entries)
        except GmpError as exc:
            return AdapterResult(False, False, "Greenbone request failed.", error=str(exc)[:2000])
        except ScopeError as exc:
            return AdapterResult(False, False, "Greenbone target is outside the authorized scope.", error=str(exc))
        return AdapterResult(False, False, "Unknown Greenbone action.", error=f"Unknown action: {action}")

    def _start(self, params: dict, targets: list[str]) -> AdapterResult:
        settings = get_settings()
        name = str(params.get("name") or "Meridian scope scan")[:80]
        target_cmd = ET.Element("create_target")
        ET.SubElement(target_cmd, "name").text = name
        ET.SubElement(target_cmd, "hosts").text = ",".join(targets)
        ET.SubElement(target_cmd, "port_list", id=settings.gvm_port_list_id)
        client = GmpClient()
        created = client.transact([target_cmd])[0]
        _ok(created)
        target_id = created.get("id") or ""
        if not target_id:
            raise GmpError("Greenbone did not return a target id.")
        task_cmd = ET.Element("create_task")
        ET.SubElement(task_cmd, "name").text = name
        ET.SubElement(task_cmd, "config", id=settings.gvm_config_id)
        ET.SubElement(task_cmd, "target", id=target_id)
        task = client.transact([task_cmd])[0]
        _ok(task)
        task_id = task.get("id") or ""
        if not task_id:
            raise GmpError("Greenbone did not return a task id.")
        start = ET.Element("start_task", {"task_id": task_id})
        started = client.transact([start])[0]
        _ok(started)
        report_id = ""
        for node in started.iter():
            if _local(node.tag) == "report_id" and (node.text or "").strip():
                report_id = node.text.strip()
        raw = (
            f"create_target id={target_id} status={created.get('status')}\n"
            f"create_task id={task_id} status={task.get('status')}\n"
            f"start_task status={started.get('status')} report_id={report_id}\n"
            f"hosts={','.join(targets)}\n"
        )
        return AdapterResult(
            True,
            False,
            f"Greenbone task {task_id} started.",
            raw_output=raw,
            extra={"gvm_task_id": task_id, "gvm_report_id": report_id, "gvm_target_id": target_id},
        )

    def _status(self, params: dict, entries: list[ScopeItem]) -> AdapterResult:
        task_id = str(params.get("task_id") or "")
        command = ET.Element("get_tasks", {"task_id": task_id, "details": "1"})
        response = GmpClient().transact([command])[0]
        _ok(response)
        hosts = extract_gvm_hosts(response)
        if not hosts:
            raise GmpError("Greenbone did not include target hosts for this task. Refusing to treat it as in scope.")
        assert_in_scope(hosts, entries, resolve=True)
        status = _task_status(response)
        return AdapterResult(
            True,
            False,
            f"Greenbone task {task_id} is {status}.",
            raw_output=f"task_id={task_id}\nstatus={status}\nhosts={', '.join(hosts)}\n",
            extra={"gvm_task_id": task_id, "gvm_status": status, "remote_hosts": hosts},
        )

    def _report(self, params: dict, entries: list[ScopeItem]) -> AdapterResult:
        task_id = str(params.get("task_id") or "")
        report_id = str(params.get("report_id") or "")
        client = GmpClient()
        if task_id:
            task = client.transact([ET.Element("get_tasks", {"task_id": task_id, "details": "1"})])[0]
            _ok(task)
            hosts = extract_gvm_hosts(task)
            if not hosts:
                raise GmpError("Greenbone did not include target hosts. The report was not downloaded.")
            assert_in_scope(hosts, entries, resolve=True)
            if not report_id:
                for node in task.iter():
                    if _local(node.tag) == "report" and node.get("id"):
                        report_id = node.get("id") or report_id
        if not report_id:
            raise GmpError("A report id or a task id with a report is required.")
        report = client.transact([ET.Element("get_reports", {"report_id": report_id, "details": "1", "ignore_pagination": "1"})])[0]
        _ok(report)
        hosts = extract_gvm_hosts(report)
        if hosts:
            assert_in_scope(hosts, entries, resolve=True)
        findings = _findings_from_report(report)
        raw = ET.tostring(report, encoding="unicode")
        if len(raw) > 400_000:
            raw = raw[:400_000] + "\n… output truncated …\n"
        return AdapterResult(
            True,
            False,
            f"Greenbone report {report_id}: {len(findings)} result(s).",
            raw_output=raw,
            findings=findings,
            extra={"gvm_task_id": task_id, "gvm_report_id": report_id, "remote_hosts": hosts},
        )
