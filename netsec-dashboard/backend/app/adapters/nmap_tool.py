from __future__ import annotations

import re
import shutil
import xml.etree.ElementTree as ET

from app.adapters.base import Adapter, AdapterResult, FindingDraft, ToolStatus
from app.adapters.process import run_command
from app.scope import ScopeItem, classify_target

SAFE_SCRIPT = (
    "default and safe and not exploit and not dos and not intrusive "
    "and not brute and not fuzzer and not malware"
)
DEFAULT_PORTS = "22,80,443,445,139,3389,8080,8443"
_PORT_RE = re.compile(r"^(?:\d{1,5}|\d{1,5}-\d{1,5})(?:,(?:\d{1,5}|\d{1,5}-\d{1,5}))*$")

INSTALL_HINT = (
    "Nmap is not on PATH.\n"
    "Install on Kali or Debian: sudo apt install nmap\n"
    "This console runs a TCP connect scan (-sT) with version detection and the NSE "
    'selector "default and safe", excluding the exploit, dos, intrusive, brute, fuzzer, '
    "and malware categories. SYN scans and user-supplied scripts are not available."
)

_CPE = {
    "nginx": ("nginx", "nginx"),
    "openssh": ("openbsd", "openssh"),
    "apache httpd": ("apache", "http_server"),
    "apache": ("apache", "http_server"),
}


def validate_ports(ports: str) -> str:
    cleaned = ports.strip()
    if not cleaned or not _PORT_RE.match(cleaned) or len(cleaned) > 200:
        raise ValueError("Ports must look like 22,80,443 or 1-1024.")
    for part in cleaned.split(","):
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start < 1 or end > 65535 or start > end:
                raise ValueError("A port range is outside 1-65535.")
        else:
            number = int(part)
            if number < 1 or number > 65535:
                raise ValueError("A port is outside 1-65535.")
    return cleaned


def _literal_targets(targets: list[str]) -> bool:
    return all(classify_target(target)[0] in {"ip", "cidr"} for target in targets)


def build_nmap_command(action: str, targets: list[str], ports: str | None = None) -> list[str]:
    if not targets:
        raise ValueError("At least one target is required.")
    canonical = [str(classify_target(target)[1]) for target in targets]
    common = ["nmap", "-T3", "--max-retries", "2", "--max-rate", "200", "--max-hostgroup", "16"]
    if _literal_targets(canonical):
        common.append("-n")
    if action == "discover":
        return [*common, "-sn", "--host-timeout", "60s", "-oX", "-", *canonical]
    if action == "scan":
        port_list = validate_ports(ports or DEFAULT_PORTS)
        return [
            *common,
            "-sT",
            "-sV",
            "--version-light",
            "-p",
            port_list,
            "--script",
            SAFE_SCRIPT,
            "--script-timeout",
            "20s",
            "--host-timeout",
            "180s",
            "-oX",
            "-",
            *canonical,
        ]
    raise ValueError(f"Unknown nmap action: {action}")


def cpe_for(product: str, version: str) -> str:
    key = (product or "").strip().lower()
    pair = _CPE.get(key)
    if not pair or not version:
        return ""
    token = version.split()[0]
    if not re.fullmatch(r"[A-Za-z0-9._-]+", token):
        return ""
    vendor, name = pair
    return f"cpe:2.3:a:{vendor}:{name}:{token}:*:*:*:*:*:*:*"


_NMAP_DOCTYPE = re.compile(r"<!doctype\s+nmaprun\s*>", re.IGNORECASE)


def parse_nmap_xml(xml_text: str):
    if not xml_text or "<nmaprun" not in xml_text:
        raise ValueError("Nmap did not return XML.")
    lowered = xml_text.lower()
    # Nmap always prints a bare <!DOCTYPE nmaprun>. Reject anything that can
    # declare entities. ElementTree is then given the document without that line.
    if any(token in lowered for token in ("<!entity", "<!element", "<!attlist", "<!notation")):
        raise ValueError("Nmap XML contains a forbidden document type.")
    for declaration in re.findall(r"<!doctype\b[^>]*>", xml_text, flags=re.IGNORECASE):
        if _NMAP_DOCTYPE.fullmatch(declaration) is None:
            raise ValueError("Nmap XML contains a forbidden document type.")
    cleaned = _NMAP_DOCTYPE.sub("", xml_text, count=1)
    try:
        root = ET.fromstring(cleaned)
    except ET.ParseError as exc:
        raise ValueError("Nmap XML could not be parsed.") from exc
    if root.tag != "nmaprun":
        raise ValueError("Nmap XML is missing the nmaprun root.")

    hosts: list[dict] = []
    findings: list[FindingDraft] = []
    open_ports = 0
    up_hosts = 0

    for host in root.findall("host"):
        status_el = host.find("status")
        state = (status_el.get("state") if status_el is not None else None) or "unknown"
        addresses = [
            addr.get("addr", "")
            for addr in host.findall("address")
            if addr.get("addrtype") in {"ipv4", "ipv6"} and addr.get("addr")
        ]
        names = [
            item.get("name", "")
            for item in host.findall("./hostnames/hostname")
            if item.get("name")
        ]
        address = addresses[0] if addresses else (names[0] if names else "")
        ports: list[dict] = []
        for port in host.findall("./ports/port"):
            try:
                number = int(port.get("portid", "0"))
            except ValueError:
                continue
            protocol = port.get("protocol") or "tcp"
            state_el = port.find("state")
            port_state = (state_el.get("state") if state_el is not None else None) or "unknown"
            service_el = port.find("service")
            service = (service_el.get("name") if service_el is not None else "") or ""
            product = (service_el.get("product") if service_el is not None else "") or ""
            version = (service_el.get("version") if service_el is not None else "") or ""
            extra = (service_el.get("extrainfo") if service_el is not None else "") or ""
            ports.append(
                {
                    "port": number,
                    "protocol": protocol,
                    "state": port_state,
                    "service": service,
                    "product": product,
                    "version": version,
                    "extrainfo": extra,
                }
            )
            if port_state == "open":
                open_ports += 1
                cpe = cpe_for(product, version)
                banner = " ".join(part for part in (service, product, version) if part).strip()
                findings.append(
                    FindingDraft(
                        kind="port",
                        severity="info",
                        title=f"Open port {number}/{protocol}" + (f" {banner}" if banner else ""),
                        target=address,
                        port=number,
                        protocol=protocol,
                        service=service,
                        product=product,
                        version=version,
                        cpe=cpe,
                        detail=(extra or "Service accepted a connection during an authorized scan.")[:400],
                        result="open",
                    )
                )
            for script in port.findall("script"):
                script_id = (script.get("id") or "script")[:80]
                output = (script.get("output") or "")[:400]
                findings.append(
                    FindingDraft(
                        kind="script",
                        severity="info",
                        title=f"NSE {script_id}",
                        target=address,
                        port=number,
                        protocol=protocol,
                        detail=output,
                        result="observed",
                    )
                )
        if state == "up":
            up_hosts += 1
            findings.append(
                FindingDraft(
                    kind="host",
                    severity="info",
                    title=f"Host {address or 'unknown'} is up",
                    target=address,
                    detail=", ".join(names) if names else "No hostname was returned.",
                    result="up",
                )
            )
        hosts.append({"address": address, "hostnames": names, "state": state, "ports": ports})

    summary = f"{up_hosts} host(s) up, {open_ports} open port(s)."
    return hosts, findings, summary


def correlation_hints(findings: list[FindingDraft]) -> list[FindingDraft]:
    """Catalog hints only. These are not vulnerability tests."""
    hints: list[FindingDraft] = []
    seen: set[tuple[str, str]] = set()
    for finding in findings:
        product = (finding.product or "").lower()
        version = finding.version or ""
        cve_id = ""
        detail = ""
        if product == "nginx" and version.startswith("1.18"):
            cve_id = "CVE-2021-23017"
            detail = (
                "The banner matches nginx 1.18.x. NVD records CVE-2021-23017 "
                "(nginx resolver, CVSS 7.7 HIGH, fixed in 1.20.1 and 1.21.0). "
                "This is a catalog hint, not a test of the condition. Look the CVE up before treating the host as affected."
            )
        elif product == "openssh" and version:
            cve_id = "CVE-2023-48795"
            detail = (
                "The banner matches OpenSSH. NVD records CVE-2023-48795 "
                "(SSH extension negotiation, CVSS 5.9 MEDIUM, fixed in OpenSSH 9.6). "
                "This is a catalog hint, not a test of the condition. Confirm the version with an NVD lookup."
            )
        if not cve_id:
            continue
        key = (finding.target, cve_id)
        if key in seen:
            continue
        seen.add(key)
        hints.append(
            FindingDraft(
                kind="cve-hint",
                severity="info",
                title=f"Possible related CVE for {finding.product} {finding.version}: {cve_id}",
                target=finding.target,
                port=finding.port,
                protocol=finding.protocol,
                service=finding.service,
                product=finding.product,
                version=finding.version,
                cpe=finding.cpe,
                cve_id=cve_id,
                detail=detail,
                result="hint",
            )
        )
    return hints


class NmapAdapter(Adapter):
    name = "nmap"
    label = "Nmap"
    blurb = (
        "Host discovery and TCP connect scans with service versions. "
        "Scripts stay in the default and safe NSE categories. Exploit, intrusive, brute, and disruption categories are excluded."
    )
    install_hint = INSTALL_HINT

    def status(self) -> ToolStatus:
        path = shutil.which("nmap")
        if not path:
            return ToolStatus(self.name, self.label, False, "nmap is not on PATH.", self.install_hint)
        return ToolStatus(self.name, self.label, True, f"Found at {path}.", self.install_hint)

    def run(self, action: str, params: dict, entries: list[ScopeItem], mode: str) -> AdapterResult:
        del entries
        targets = list(params.get("targets") or [])
        ports = params.get("ports")
        try:
            command = build_nmap_command(action, targets, ports if isinstance(ports, str) else None)
        except ValueError as exc:
            return AdapterResult(False, False, "Nmap parameters were rejected.", error=str(exc))
        if mode == "demo":
            from app.adapters.demo_samples import demo_banner, demo_nmap_xml

            xml_text = demo_nmap_xml(action, targets)
            try:
                hosts, findings, summary = parse_nmap_xml(xml_text)
            except ValueError as exc:
                return AdapterResult(False, True, "Demo Nmap output could not be parsed.", error=str(exc))
            findings.extend(correlation_hints(findings))
            return AdapterResult(
                True,
                True,
                "Demo sample. " + summary,
                raw_output=demo_banner() + xml_text,
                findings=findings,
                extra={"hosts": hosts, "command": command},
            )
        if not shutil.which("nmap"):
            return AdapterResult(False, False, "Nmap is not available.", error=self.install_hint, raw_output=self.install_hint)
        code, out, err = run_command(command, timeout=200)
        display = "$ " + " ".join(command) + "\n" + (out or "")
        if err:
            display += "\n" + err
        if "<nmaprun" not in (out or ""):
            message = err.strip() or f"nmap exited {code} without XML."
            return AdapterResult(False, False, "Nmap did not return a result.", error=message[:2000], raw_output=display)
        try:
            hosts, findings, summary = parse_nmap_xml(out)
        except ValueError as exc:
            return AdapterResult(False, False, "Nmap output could not be parsed.", error=str(exc), raw_output=display)
        findings.extend(correlation_hints(findings))
        if code not in {0, 1}:
            summary = f"nmap exited {code}. " + summary
        return AdapterResult(
            True,
            False,
            summary,
            raw_output=display,
            findings=findings,
            extra={"hosts": hosts, "command": command, "exit_code": code},
        )
