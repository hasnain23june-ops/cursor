from __future__ import annotations

import json
import re
from pathlib import Path

from app.adapters.nmap_tool import DEFAULT_PORTS, validate_ports
from app.scope import canonical_target, classify_target

ACTIONS = {
    "nmap": {"discover", "scan"},
    "netdiscover": {"passive", "active"},
    "tshark": {"capture"},
    "greenbone": {"start", "status", "report"},
    "nessus": {"launch", "status", "report"},
    "nvd": {"lookup"},
    "oscap": {"eval"},
}

_IFACE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,31}$")
_GMP_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")
_SCAN_ID = re.compile(r"^\d{1,12}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_CPE = re.compile(r"^cpe:2\.3:[A-Za-z0-9._*\-:/]+$")
_PROFILE = re.compile(r"^[A-Za-z0-9_.:-]{1,180}$")
_KEYWORD = re.compile(r"^[A-Za-z0-9 ._+\-:/]{2,80}$")


def normalize_params(tool: str, action: str, params: dict) -> dict:
    if action not in ACTIONS.get(tool, set()):
        raise ValueError(f"{tool} does not support {action}.")
    if not isinstance(params, dict):
        raise ValueError("Parameters must be an object.")
    if len(params) > 20:
        raise ValueError("Too many parameters.")
    if len(json.dumps(params, default=str)) > 8000:
        raise ValueError("Parameters are too large.")
    if tool == "nmap":
        cleaned = {"targets": _targets(params.get("targets"), required=True)}
        if action == "scan":
            ports = params.get("ports") or DEFAULT_PORTS
            if not isinstance(ports, str):
                raise ValueError("Ports must be a string.")
            cleaned["ports"] = validate_ports(ports)
        return cleaned
    if tool == "netdiscover":
        count = _int(params.get("count"), 5, 1, 20, "Count")
        if action == "active":
            targets = _targets(params.get("targets"), required=True)
            if len(targets) != 1 or classify_target(targets[0])[0] != "cidr":
                raise ValueError("Active discovery takes one CIDR inside the saved scope.")
            return {"targets": targets, "count": count}
        if params.get("targets"):
            raise ValueError("Passive discovery does not take a target list. Addresses outside the saved scope are dropped.")
        interface = str(params.get("interface") or "")
        if interface and not _IFACE.match(interface):
            raise ValueError("Interface name is not valid.")
        return {"interface": interface, "count": count}
    if tool == "tshark":
        targets = _targets(params.get("targets"), required=True)
        for target in targets:
            if classify_target(target)[0] == "hostname":
                raise ValueError("Packet capture accepts in-scope IP addresses and IPv4 CIDRs, not hostnames.")
        interface = str(params.get("interface") or "")
        if not _IFACE.match(interface):
            raise ValueError("Choose an interface name such as eth0.")
        return {
            "targets": targets,
            "interface": interface,
            "duration": _int(params.get("duration"), 10, 1, 120, "Duration"),
            "packet_limit": _int(params.get("packet_limit"), 200, 1, 2000, "Packet limit"),
        }
    if tool == "greenbone":
        targets = _targets(params.get("targets"), required=True)
        if action == "start":
            return {"targets": targets, "name": _label(params.get("name") or "Meridian scope scan")}
        task_id = str(params.get("task_id") or "")
        if not _GMP_ID.match(task_id):
            raise ValueError("task_id is required.")
        cleaned = {"targets": targets, "task_id": task_id}
        if action == "report":
            report_id = str(params.get("report_id") or "")
            if report_id:
                if not _GMP_ID.match(report_id):
                    raise ValueError("report_id is not valid.")
                cleaned["report_id"] = report_id
        return cleaned
    if tool == "nessus":
        scan_id = str(params.get("scan_id") or "").strip()
        if not _SCAN_ID.match(scan_id):
            raise ValueError("scan_id must be the numeric Nessus scan id.")
        return {"scan_id": scan_id, "targets": _targets(params.get("targets"), required=True)}
    if tool == "nvd":
        keyword = str(params.get("keyword") or "").strip()
        cpe = str(params.get("cpe") or "").strip()
        cve_id = str(params.get("cve_id") or "").strip().upper()
        if sum(bool(part) for part in (keyword, cpe, cve_id)) != 1:
            raise ValueError("Provide one of keyword, cpe, or cve_id.")
        if keyword and not _KEYWORD.match(keyword):
            raise ValueError("Keyword may contain letters, numbers, spaces, and . _ + - : /.")
        if cpe and (len(cpe) > 200 or not _CPE.match(cpe)):
            raise ValueError("CPE must be a CPE 2.3 string.")
        if cve_id and not _CVE.match(cve_id):
            raise ValueError("CVE id must look like CVE-2021-23017.")
        return {"keyword": keyword, "cpe": cpe, "cve_id": cve_id}
    if tool == "oscap":
        profile = str(params.get("profile") or "").strip()
        if not _PROFILE.match(profile):
            raise ValueError("Profile id may contain letters, numbers, and . _ : -.")
        benchmark = str(params.get("benchmark") or "").strip()
        if benchmark and (len(benchmark) > 400 or "\x00" in benchmark or ".." in Path(benchmark).parts):
            raise ValueError("Benchmark path cannot contain '..'.")
        return {"profile": profile, "benchmark": benchmark}
    raise ValueError("Unknown tool.")


def _targets(value: object, *, required: bool) -> list[str]:
    if value is None or value == "":
        if required:
            raise ValueError("At least one target is required.")
        return []
    parts: list[str] = []
    if isinstance(value, str):
        parts = re.split(r"[\s,]+", value.strip())
    elif isinstance(value, list):
        for item in value:
            if not isinstance(item, str):
                raise ValueError("Targets must be strings.")
            parts.extend(re.split(r"[\s,]+", item.strip()))
    else:
        raise ValueError("Targets must be a string or a list of strings.")
    parts = [part for part in parts if part]
    if required and not parts:
        raise ValueError("At least one target is required.")
    if len(parts) > 32:
        raise ValueError("A job can include at most 32 targets.")
    return [canonical_target(part) for part in parts]


def _int(value: object, default: int, lo: int, hi: int, label: str) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValueError(f"{label} must be an integer.")
    if isinstance(value, str):
        if not re.fullmatch(r"\d+", value.strip()):
            raise ValueError(f"{label} must be an integer.")
        value = int(value.strip())
    if value < lo or value > hi:
        raise ValueError(f"{label} must be between {lo} and {hi}.")
    return int(value)


def _label(value: object) -> str:
    text = re.sub(r"[\x00-\x1f]", "", str(value)).strip()
    return (text or "Meridian scope scan")[:80]
