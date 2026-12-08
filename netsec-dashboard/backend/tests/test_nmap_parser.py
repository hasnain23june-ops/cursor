from pathlib import Path

import pytest

from app.adapters.demo_samples import demo_nmap_xml
from app.adapters.nmap_tool import SAFE_SCRIPT, build_nmap_command, parse_nmap_xml
from app.adapters.tshark_tool import build_bpf
from app.services.params import normalize_params

FIXTURE = Path(__file__).parent / "fixtures" / "nmap_sample.xml"


def test_nmap_xml_parser_reads_hosts_ports_and_scripts():
    hosts, findings, summary = parse_nmap_xml(FIXTURE.read_text(encoding="utf-8"))
    states = {host["address"]: host["state"] for host in hosts}
    assert states == {"10.10.10.5": "up", "10.10.10.9": "down"}
    web = next(host for host in hosts if host["address"] == "10.10.10.5")
    assert web["hostnames"] == ["lab-web.internal"]
    ports = {item["port"]: item for item in web["ports"]}
    assert ports[22]["state"] == "open"
    assert ports[22]["product"] == "OpenSSH"
    assert ports[22]["version"] == "8.9p1"
    assert ports[80]["product"] == "nginx"
    assert ports[80]["version"] == "1.18.0"
    assert ports[443]["state"] == "filtered"
    assert ports[23]["state"] == "closed"

    open_ports = [item for item in findings if item.kind == "port"]
    assert {item.port for item in open_ports} == {22, 80}
    nginx = next(item for item in open_ports if item.port == 80)
    assert nginx.service == "http"
    assert nginx.cpe == "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"
    scripts = [item for item in findings if item.kind == "script"]
    assert len(scripts) == 1
    assert scripts[0].title == "NSE http-title"
    assert "Lab portal" in scripts[0].detail
    assert "2 host(s) up" not in summary
    assert "1 host(s) up" in summary
    assert "2 open port(s)" in summary


def test_parser_rejects_broken_xml():
    with pytest.raises(ValueError):
        parse_nmap_xml("<nope>")
    with pytest.raises(ValueError, match="forbidden"):
        parse_nmap_xml("<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><nmaprun></nmaprun>")
    with pytest.raises(ValueError, match="forbidden"):
        parse_nmap_xml("<!DOCTYPE foo><nmaprun></nmaprun>")


def test_parser_accepts_the_doctype_nmap_prints():
    body = FIXTURE.read_text(encoding="utf-8")
    payload = body.replace(
        '<?xml version="1.0"?>',
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<!DOCTYPE nmaprun>\n"
        '<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>',
        1,
    )
    hosts, _findings, summary = parse_nmap_xml(payload)
    assert any(host["address"] == "10.10.10.5" for host in hosts)
    assert "1 host(s) up" in summary


def test_demo_scan_xml_round_trips_through_the_parser():
    parsed_hosts, findings, _summary = parse_nmap_xml(demo_nmap_xml("scan", ["10.10.10.5"]))
    assert parsed_hosts[0]["address"] == "10.10.10.5"
    assert any(item.product == "nginx" and item.version == "1.18.0" for item in findings)


def test_scan_command_stays_in_safe_script_categories():
    command = build_nmap_command("scan", ["10.10.10.5"], "80,443")
    script = command[command.index("--script") + 1]
    assert script == SAFE_SCRIPT
    assert "not exploit" in script
    assert "not dos" in script
    assert "not intrusive" in script
    assert "not brute" in script
    assert "-sT" in command
    assert "-sS" not in command
    assert "vuln" not in script
    with pytest.raises(ValueError):
        build_nmap_command("scan", ["10.10.10.5"], "-oX")
    with pytest.raises(ValueError):
        build_nmap_command("scan", ["-iL"], "80")


def test_user_script_argument_is_dropped():
    params = normalize_params(
        "nmap",
        "scan",
        {"targets": "10.10.10.5", "ports": "80", "scripts": "exploit", "bpf": "not allowed"},
    )
    assert params == {"targets": ["10.10.10.5"], "ports": "80"}


def test_capture_filter_is_built_only_from_parsed_addresses():
    assert build_bpf(["10.10.10.5", "10.10.10.0/24"]) == "host 10.10.10.5 or net 10.10.10.0/24"
    with pytest.raises(ValueError):
        build_bpf(["10.10.10.5; rm -rf /"])
    with pytest.raises(ValueError):
        build_bpf(["lab-web.internal"])
