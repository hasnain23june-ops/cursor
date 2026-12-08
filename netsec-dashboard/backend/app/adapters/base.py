from __future__ import annotations

from dataclasses import dataclass, field


SEVERITIES = {"info", "low", "medium", "high", "critical"}


@dataclass
class FindingDraft:
    kind: str
    severity: str
    title: str
    target: str = ""
    port: int | None = None
    protocol: str = ""
    service: str = ""
    product: str = ""
    version: str = ""
    cpe: str = ""
    cve_id: str = ""
    detail: str = ""
    result: str = ""

    def normalized(self) -> "FindingDraft":
        severity = self.severity.lower()
        if severity not in SEVERITIES:
            severity = "info"
        self.severity = severity
        self.title = (self.title or "Finding")[:300]
        self.detail = (self.detail or "")[:1500]
        self.target = (self.target or "")[:255]
        self.cve_id = (self.cve_id or "")[:32]
        self.cpe = (self.cpe or "")[:240]
        return self


@dataclass
class AdapterResult:
    ok: bool
    demo: bool
    summary: str
    raw_output: str = ""
    error: str = ""
    findings: list[FindingDraft] = field(default_factory=list)
    extra: dict = field(default_factory=dict)


@dataclass
class ToolStatus:
    tool: str
    label: str
    available: bool
    detail: str
    install_hint: str


class Adapter:
    name = ""
    label = ""
    blurb = ""
    install_hint = ""

    def status(self) -> ToolStatus:
        raise NotImplementedError

    def run(self, action: str, params: dict, entries: list, mode: str) -> AdapterResult:
        raise NotImplementedError
