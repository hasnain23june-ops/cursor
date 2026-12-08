from __future__ import annotations

import re
import shutil

from app.adapters.base import Adapter, AdapterResult, FindingDraft, ToolStatus
from app.adapters.demo_samples import demo_banner, demo_hosts_for, demo_netdiscover_text
from app.adapters.process import run_command
from app.scope import ScopeItem, assert_in_scope, classify_target, target_in_scope

INSTALL_HINT = (
    "netdiscover is not on PATH.\n"
    "Install on Kali: sudo apt install netdiscover\n"
    "Active discovery accepts one CIDR that is already inside the saved scope. "
    "Passive listens are filtered: addresses outside the saved scope are dropped and are not stored."
)

_LINE = re.compile(
    r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3})\s*[, ]\s*(?P<mac>[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})"
)


def parse_netdiscover(text: str) -> list[dict]:
    rows = []
    seen: set[str] = set()
    for line in text.splitlines():
        match = _LINE.search(line)
        if not match:
            continue
        ip = match.group("ip")
        if ip in seen:
            continue
        seen.add(ip)
        vendor = ""
        if "," in line:
            parts = [part.strip() for part in line.split(",")]
            if len(parts) >= 5:
                vendor = parts[-1]
        rows.append({"ip": ip, "mac": match.group("mac").lower(), "vendor": vendor[:80]})
    return rows


def _validate_iface(value: str) -> str:
    if not value:
        return ""
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.:-]{0,31}", value):
        raise ValueError("Interface name is not valid.")
    return value


class NetdiscoverAdapter(Adapter):
    name = "netdiscover"
    label = "netdiscover"
    blurb = "ARP host discovery on one authorized range, or a passive listen whose results are filtered to the saved scope."
    install_hint = INSTALL_HINT

    def status(self) -> ToolStatus:
        path = shutil.which("netdiscover")
        if not path:
            return ToolStatus(self.name, self.label, False, "netdiscover is not on PATH.", self.install_hint)
        return ToolStatus(self.name, self.label, True, f"Found at {path}.", self.install_hint)

    def run(self, action: str, params: dict, entries: list[ScopeItem], mode: str) -> AdapterResult:
        try:
            interface = _validate_iface(str(params.get("interface") or ""))
            count = int(params.get("count") or 5)
        except ValueError as exc:
            return AdapterResult(False, False, "netdiscover parameters were rejected.", error=str(exc))
        targets = list(params.get("targets") or [])
        if mode == "demo":
            if action == "active":
                hosts = demo_hosts_for(targets)
            else:
                scope_values = [item.value for item in entries if item.kind in {"cidr", "host"}]
                hosts = demo_hosts_for(scope_values) if scope_values else []
            body = demo_netdiscover_text(hosts)
            return self._from_text(body, entries, demo=True, note="Demo sample.")
        if not shutil.which("netdiscover"):
            return AdapterResult(False, False, "netdiscover is not available.", error=self.install_hint, raw_output=self.install_hint)
        if action == "active":
            if len(targets) != 1 or classify_target(targets[0])[0] != "cidr":
                return AdapterResult(False, False, "Active discovery needs one CIDR.", error="Active discovery takes one in-scope CIDR.")
            try:
                assert_in_scope(targets, entries, resolve=False)
            except Exception as exc:
                return AdapterResult(False, False, "Target is outside the authorized scope.", error=str(exc))
            command = ["netdiscover", "-P", "-r", targets[0], "-c", str(count)]
        elif action == "passive":
            command = ["netdiscover", "-p", "-P", "-c", str(count)]
            if interface:
                command[1:1] = ["-i", interface]
        else:
            return AdapterResult(False, False, "Unknown netdiscover action.", error=f"Unknown action: {action}")
        _code, out, err = run_command(command, timeout=25)
        text = "$ " + " ".join(command) + "\n" + (out or "")
        if err:
            text += "\n" + err
        if not out and err:
            return AdapterResult(False, False, "netdiscover failed.", error=err.strip()[:2000], raw_output=text)
        return self._from_text(text, entries, demo=False, note="Live discovery.")

    def _from_text(self, text: str, entries: list[ScopeItem], *, demo: bool, note: str) -> AdapterResult:
        rows = parse_netdiscover(text)
        kept = []
        dropped = 0
        for row in rows:
            if target_in_scope(row["ip"], entries, resolve=False):
                kept.append(row)
            else:
                dropped += 1
        findings = [
            FindingDraft(
                kind="discovery",
                severity="info",
                title=f"Discovered {row['ip']}",
                target=row["ip"],
                detail=f"MAC {row['mac']}" + (f" · {row['vendor']}" if row["vendor"] else ""),
                result="in-scope",
            )
            for row in kept
        ]
        lines: list[str] = []
        if text.startswith("$ "):
            lines.append(text.splitlines()[0])
        for row in kept:
            lines.append(f"{row['ip']},{row['mac']},1,60,{row['vendor']}")
        if dropped:
            lines.append(
                f"# {dropped} address(es) outside the saved scope were discarded and are not stored."
            )
        visible = "\n".join(lines) + "\n"
        prefix = demo_banner() if demo else ""
        summary = f"{note} {len(kept)} in-scope host(s)."
        if dropped:
            summary += f" {dropped} out-of-scope address(es) dropped."
        return AdapterResult(
            True,
            demo,
            summary,
            raw_output=prefix + visible,
            findings=findings,
            extra={"hosts": kept, "dropped_out_of_scope": dropped},
        )
