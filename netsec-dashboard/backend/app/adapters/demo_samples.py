from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET

from app.adapters.base import FindingDraft
from app.scope import classify_target

DEMO_CVES = [
    {
        "cve_id": "CVE-2021-23017",
        "severity": "HIGH",
        "score": "7.7",
        "published": "2021-06-01T13:15:07.853",
        "cpe": "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*",
        "keywords": ["nginx", "cve-2021-23017", "1.18.0"],
        "description": (
            "Sample offline record for CVE-2021-23017. NVD describes a security issue in the nginx "
            "resolver: a forged DNS response can cause a one-byte memory overwrite, crashing a worker "
            "or causing other impact. The recorded CVSS v3.1 score is 7.7 HIGH. Fixed in nginx 1.20.1 and 1.21.0. "
            "A live lookup replaces this text with the current NVD API 2.0 record. This console does not test the condition."
        ),
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2021-23017",
            "https://www.cve.org/CVERecord?id=CVE-2021-23017",
        ],
    },
    {
        "cve_id": "CVE-2023-44487",
        "severity": "HIGH",
        "score": "7.5",
        "published": "2023-10-10T14:15:10.883",
        "cpe": "",
        "keywords": ["http/2", "http2", "nginx", "cve-2023-44487", "rapid"],
        "description": (
            "Sample offline record for CVE-2023-44487. NVD rates the HTTP/2 rapid-reset condition "
            "CVSS v3.1 7.5 HIGH: a peer can cancel many streams and consume server resources. "
            "Review the vendor advisory for the product you detected. A live lookup replaces this sample. "
            "This console does not generate that traffic."
        ),
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2023-44487",
            "https://www.cve.org/CVERecord?id=CVE-2023-44487",
        ],
    },
    {
        "cve_id": "CVE-2023-48795",
        "severity": "MEDIUM",
        "score": "5.9",
        "published": "2023-12-18T16:15:10.897",
        "cpe": "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*",
        "keywords": ["openssh", "ssh", "cve-2023-48795", "terrapin", "8.9"],
        "description": (
            "Sample offline record for CVE-2023-48795. NVD describes an integrity weakness in SSH "
            "extension negotiation (OpenSSH before 9.6 and other implementations) that can downgrade "
            "some security features. CVSS v3.1 5.9 MEDIUM. A live lookup replaces this sample. "
            "This console does not attempt the condition."
        ),
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2023-48795",
            "https://www.cve.org/CVERecord?id=CVE-2023-48795",
        ],
    },
]


def demo_banner() -> str:
    return (
        "# DEMO MODE\n"
        "# Sample result for review. No packets were sent and no scanner was contacted.\n\n"
    )


def demo_hosts_for(targets: list[str]) -> list[str]:
    hosts: list[str] = []
    for target in targets:
        kind, parsed = classify_target(target)
        if kind == "ip":
            hosts.append(str(parsed))
        elif kind == "hostname":
            hosts.append(str(parsed))
        else:
            network = parsed
            assert isinstance(network, (ipaddress.IPv4Network, ipaddress.IPv6Network))
            picks: list[str] = []
            if isinstance(network, ipaddress.IPv4Network):
                base = int(network.network_address)
                for offset in (1, 5, 12):
                    candidate = ipaddress.ip_address(base + offset)
                    if candidate in network and candidate != network.network_address:
                        if network.prefixlen < 31 and candidate == network.broadcast_address:
                            continue
                        picks.append(str(candidate))
            if not picks:
                picks.append(str(next(iter(network.hosts()), network.network_address)))
            hosts.extend(picks[:3])
    ordered: list[str] = []
    for host in hosts:
        if host not in ordered:
            ordered.append(host)
    return ordered[:8]


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def demo_nmap_xml(action: str, targets: list[str]) -> str:
    hosts = demo_hosts_for(targets) or ["10.10.10.5"]
    root = ET.Element("nmaprun", scanner="nmap", args="demo", version="7.94")
    for index, host in enumerate(hosts):
        node = ET.SubElement(root, "host")
        ET.SubElement(node, "status", state="up")
        if _is_ip(host):
            version = "ipv6" if ":" in host else "ipv4"
            ET.SubElement(node, "address", addr=host, addrtype=version)
        else:
            names = ET.SubElement(node, "hostnames")
            ET.SubElement(names, "hostname", name=host, type="user")
        if action != "scan":
            continue
        ports = ET.SubElement(node, "ports")
        if index == 0:
            spec = [
                (22, "open", "ssh", "OpenSSH", "8.9p1", "Ubuntu"),
                (80, "open", "http", "nginx", "1.18.0", ""),
                (443, "filtered", "https", "", "", ""),
            ]
        elif index == 1:
            spec = [
                (445, "open", "microsoft-ds", "", "", ""),
                (139, "open", "netbios-ssn", "", "", ""),
            ]
        else:
            spec = [(22, "open", "ssh", "OpenSSH", "8.9p1", "")]
        for port, state, service, product, version, extra in spec:
            port_el = ET.SubElement(ports, "port", protocol="tcp", portid=str(port))
            ET.SubElement(port_el, "state", state=state)
            attrib = {"name": service} if service else {"name": "unknown"}
            if product:
                attrib["product"] = product
            if version:
                attrib["version"] = version
            if extra:
                attrib["extrainfo"] = extra
            ET.SubElement(port_el, "service", attrib)
            if port == 80 and state == "open":
                ET.SubElement(port_el, "script", id="http-title", output="Lab portal")
    return ET.tostring(root, encoding="unicode")


def demo_netdiscover_text(hosts: list[str]) -> str:
    lines = ["# parseable sample"]
    for index, host in enumerate(hosts, start=1):
        if not _is_ip(host) or ":" in host:
            continue
        mac = f"02:10:10:00:00:{index:02x}"
        lines.append(f"{host},{mac},1,60,Demo lab NIC")
    return "\n".join(lines) + "\n"


def demo_packets(targets: list[str]) -> tuple[list[dict], list[dict]]:
    hosts = [host for host in demo_hosts_for(targets) if _is_ip(host) and ":" not in host]
    if not hosts:
        hosts = ["10.10.10.5"]
    source = hosts[0]
    gateway = hosts[1] if len(hosts) > 1 else hosts[0]
    packets = [
        {"n": 1, "time": "0.000000", "src": source, "dst": gateway, "protocols": "eth:ip:tcp", "length": 74, "info": "TCP 51514 → 443 [SYN]"},
        {"n": 2, "time": "0.001204", "src": gateway, "dst": source, "protocols": "eth:ip:tcp", "length": 74, "info": "TCP 443 → 51514 [SYN, ACK]"},
        {"n": 3, "time": "0.001511", "src": source, "dst": gateway, "protocols": "eth:ip:tcp", "length": 66, "info": "TCP 51514 → 443 [ACK]"},
        {"n": 4, "time": "0.004880", "src": source, "dst": gateway, "protocols": "eth:ip:tcp:tls", "length": 583, "info": "TLS Client Hello"},
        {"n": 5, "time": "0.012440", "src": gateway, "dst": source, "protocols": "eth:ip:tcp:tls", "length": 1412, "info": "TLS Server Hello"},
        {"n": 6, "time": "0.040112", "src": source, "dst": gateway, "protocols": "eth:ip:udp:dns", "length": 78, "info": "DNS query A lab-web.internal"},
        {"n": 7, "time": "0.041002", "src": gateway, "dst": source, "protocols": "eth:ip:udp:dns", "length": 94, "info": "DNS response A"},
        {"n": 8, "time": "0.080331", "src": source, "dst": gateway, "protocols": "eth:ip:tcp", "length": 66, "info": "TCP 51514 → 80 [SYN]"},
    ]
    protocols = _protocol_totals(packets)
    return packets, protocols


def _protocol_totals(packets: list[dict]) -> list[dict]:
    counts: dict[str, dict[str, int]] = {}
    for packet in packets:
        for name in str(packet.get("protocols", "")).split(":"):
            if not name:
                continue
            slot = counts.setdefault(name, {"frames": 0, "bytes": 0})
            slot["frames"] += 1
            slot["bytes"] += int(packet.get("length") or 0)
    return [{"name": name, **values} for name, values in counts.items()]


def demo_greenbone(targets: list[str]) -> tuple[str, list[FindingDraft], dict]:
    hosts = demo_hosts_for(targets)
    host = hosts[0] if hosts else "10.10.10.5"
    findings = [
        FindingDraft(
            kind="vuln",
            severity="medium",
            title="TLS certificate expires within 30 days",
            target=host,
            port=443,
            protocol="tcp",
            service="https",
            detail="Sample Greenbone result. The certificate end date is inside the scanner's warning window. Renew it and re-check. This console did not contact a scanner.",
            result="observed",
        ),
        FindingDraft(
            kind="vuln",
            severity="low",
            title="HTTP server header discloses the product version",
            target=host,
            port=80,
            protocol="tcp",
            service="http",
            product="nginx",
            version="1.18.0",
            cve_id="CVE-2021-23017",
            detail="Sample Greenbone result. The banner names nginx 1.18.0. Compare it with CVE-2021-23017 in NVD. This is not an exploit check.",
            result="observed",
        ),
        FindingDraft(
            kind="vuln",
            severity="info",
            title="TCP timestamps are enabled",
            target=hosts[1] if len(hosts) > 1 else host,
            protocol="tcp",
            detail="Sample Greenbone result. TCP timestamps are visible. Review the host baseline. No disruption was attempted.",
            result="observed",
        ),
    ]
    raw = (
        "GMP create_target status=201 (sample)\n"
        "GMP create_task status=201 id=demo-task-1001 (sample)\n"
        "GMP start_task status=202 report_id=demo-report-1001 (sample)\n"
        f"hosts={', '.join(hosts)}\n"
    )
    extra = {"gvm_task_id": "demo-task-1001", "gvm_report_id": "demo-report-1001", "remote_hosts": hosts}
    return raw, findings, extra


def demo_nessus(targets: list[str], action: str) -> tuple[str, list[FindingDraft], dict]:
    hosts = demo_hosts_for(targets)
    host = hosts[0] if hosts else "10.10.10.5"
    other = hosts[1] if len(hosts) > 1 else host
    findings = [
        FindingDraft(
            kind="vuln",
            severity="medium",
            title="SSL certificate is self-signed",
            target=host,
            port=443,
            protocol="tcp",
            service="https",
            detail="Sample Nessus result. The certificate is not signed by a trusted lab CA. Replace it if this host serves operators. No credentials were tested.",
            result="observed",
        ),
        FindingDraft(
            kind="vuln",
            severity="info",
            title="HTTP server type and version",
            target=host,
            port=80,
            protocol="tcp",
            service="http",
            product="nginx",
            version="1.18.0",
            detail="Sample Nessus result. The server header identifies nginx 1.18.0. Use the CVE page to compare it with NVD.",
            result="observed",
        ),
        FindingDraft(
            kind="vuln",
            severity="low",
            title="SMB signing is not required",
            target=other,
            port=445,
            protocol="tcp",
            service="microsoft-ds",
            detail="Sample Nessus result. The scanner reported that SMB signing is not required. Require signing in the host policy. This console does not attempt authentication.",
            result="observed",
        ),
    ]
    raw = (
        f"Nessus {action} (sample)\n"
        "scan_id=42\n"
        "status=completed\n"
        f"targets={', '.join(hosts)}\n"
        "export=ready (sample nessus XML was not downloaded)\n"
    )
    return raw, findings, {"nessus_scan_id": "42", "nessus_status": "completed", "remote_hosts": hosts}


def demo_oscap(profile: str) -> tuple[str, list[FindingDraft], dict]:
    rules = [
        ("xccdf_org.ssgproject.content_rule_kernel_module_cramfs_disabled", "Ensure mounting of cramfs is disabled", "pass", "low"),
        ("xccdf_org.ssgproject.content_rule_kernel_module_squashfs_disabled", "Ensure mounting of squashfs is disabled", "pass", "low"),
        ("xccdf_org.ssgproject.content_rule_partition_for_tmp", "Ensure /tmp is a separate partition", "fail", "medium"),
        ("xccdf_org.ssgproject.content_rule_mount_option_tmp_nodev", "Ensure nodev on /tmp", "fail", "medium"),
        ("xccdf_org.ssgproject.content_rule_mount_option_tmp_noexec", "Ensure noexec on /tmp", "pass", "medium"),
        ("xccdf_org.ssgproject.content_rule_mount_option_dev_shm_nodev", "Ensure nodev on /dev/shm", "pass", "medium"),
        ("xccdf_org.ssgproject.content_rule_file_permissions_etc_passwd", "Ensure permissions on /etc/passwd", "pass", "medium"),
        ("xccdf_org.ssgproject.content_rule_file_permissions_etc_shadow", "Ensure permissions on /etc/shadow", "pass", "high"),
        ("xccdf_org.ssgproject.content_rule_sshd_disable_root_login", "Ensure SSH root login is disabled", "pass", "high"),
        ("xccdf_org.ssgproject.content_rule_sshd_protocol", "Ensure SSH protocol is not set to 1", "pass", "high"),
        ("xccdf_org.ssgproject.content_rule_accounts_password_set_max_life_existing", "Ensure password expiration is 365 days or less", "fail", "medium"),
        ("xccdf_org.ssgproject.content_rule_service_firewalld_enabled", "Ensure a firewall is active", "pass", "medium"),
    ]
    findings = []
    passed = 0
    failed = 0
    for rule_id, title, result, severity in rules:
        if result == "pass":
            passed += 1
            finding_severity = "info"
        else:
            failed += 1
            finding_severity = severity
        findings.append(
            FindingDraft(
                kind="compliance",
                severity=finding_severity,
                title=title,
                target="local",
                detail=(
                    f"{rule_id}. Sample OpenSCAP result for profile {profile}. "
                    "The benchmark expects this setting. Review the host and the CIS control text. "
                    "This console did not run oscap."
                ),
                result=result,
            )
        )
    total = passed + failed
    score = round(100 * passed / total) if total else 0
    raw = f"oscap xccdf eval --profile {profile} (sample)\nTitle: CIS sample profile\npass={passed} fail={failed} score={score}\n"
    return raw, findings, {"compliance": {"pass": passed, "fail": failed, "score": score, "profile": profile}}


def match_demo_cves(keyword: str = "", cpe: str = "", cve_id: str = "") -> list[dict]:
    needle = (cve_id or keyword or cpe).lower()
    if cve_id:
        exact = [row for row in DEMO_CVES if row["cve_id"].lower() == cve_id.lower()]
        return exact or list(DEMO_CVES)
    matched = []
    for row in DEMO_CVES:
        haystack = " ".join([row["cve_id"], row["description"], row["cpe"], *row["keywords"]]).lower()
        if needle and needle in haystack:
            matched.append(row)
        elif needle and any(part and part in haystack for part in needle.replace(":", " ").split()):
            matched.append(row)
    return matched or list(DEMO_CVES)
