from __future__ import annotations

import os
import re
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path

from app.adapters.base import Adapter, AdapterResult, FindingDraft, ToolStatus
from app.adapters.demo_samples import demo_banner, demo_oscap
from app.adapters.process import run_command
from app.config import PROJECT_DIR, get_settings

INSTALL_HINT = (
    "OpenSCAP (oscap) is not on PATH, or no benchmark XML was found.\n"
    "Install on Kali or Debian: sudo apt install openscap-utils scap-security-guide\n"
    "Data streams usually live in /usr/share/xml/scap/ssg/content/ssg-*-ds.xml.\n"
    "You can also copy a benchmark XML into data/benchmarks/ or set OSCAP_BENCHMARK_DIR.\n"
    "Example profile id: xccdf_org.ssgproject.content_profile_cis_level1_server\n"
    "This console evaluates a local benchmark file. It does not scan remote hosts."
)

def benchmark_roots() -> list[Path]:
    roots = [
        (get_settings().data_dir / "benchmarks").resolve(),
        PROJECT_DIR / "data" / "benchmarks",
        Path("/usr/share/xml/scap"),
        Path("/usr/share/scap"),
    ]
    configured = get_settings().oscap_benchmark_dir.strip()
    if configured:
        path = Path(configured).expanduser()
        if path.is_absolute():
            roots.insert(0, path)
    unique: list[Path] = []
    for root in roots:
        resolved = root.resolve()
        if resolved not in unique:
            unique.append(resolved)
    return unique


def _within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def resolve_benchmark(user_path: str) -> Path:
    if not user_path or len(user_path) > 400 or "\x00" in user_path:
        raise ValueError("Benchmark path is invalid.")
    candidate = Path(user_path)
    if ".." in candidate.parts:
        raise ValueError("Benchmark path cannot contain '..'.")
    roots = benchmark_roots()
    if candidate.is_absolute():
        resolved = candidate.resolve()
        if resolved.suffix.lower() != ".xml" or not resolved.is_file():
            raise ValueError("Benchmark must be an existing XML file inside an allowed directory.")
        if not any(_within(resolved, root) for root in roots):
            raise ValueError("Benchmark path is outside the allowed directories.")
        return resolved
    matches: list[Path] = []
    for root in roots:
        if not root.is_dir():
            continue
        direct = (root / candidate).resolve()
        if direct.is_file() and direct.suffix.lower() == ".xml" and _within(direct, root):
            matches.append(direct)
    if not matches:
        raise ValueError(
            "Benchmark XML was not found. Copy it into data/benchmarks/ or install scap-security-guide."
        )
    if len(matches) > 1:
        raise ValueError("Benchmark name matches more than one file. Pass a more specific path.")
    return matches[0]


def list_benchmarks() -> list[str]:
    found: list[str] = []
    for root in benchmark_roots():
        if not root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            current = Path(dirpath)
            try:
                depth = len(current.resolve().relative_to(root.resolve()).parts)
            except ValueError:
                dirnames.clear()
                continue
            if depth > 3:
                dirnames.clear()
                continue
            for name in filenames:
                if name.lower().endswith(".xml"):
                    found.append(str(current / name))
                    if len(found) >= 100:
                        return found
    return found


def parse_oscap_results(xml_text: str) -> list[FindingDraft]:
    if "<!doctype" in xml_text.lower() or "<!entity" in xml_text.lower():
        raise ValueError("OpenSCAP result XML contains a forbidden document type.")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValueError("OpenSCAP results could not be parsed.") from exc
    findings: list[FindingDraft] = []
    for node in root.iter():
        tag = node.tag.rsplit("}", 1)[-1]
        if tag != "rule-result":
            continue
        result = ""
        title = node.get("idref") or "rule"
        severity = (node.get("severity") or "medium").lower()
        for child in list(node):
            local = child.tag.rsplit("}", 1)[-1]
            if local == "result" and child.text:
                result = child.text.strip().lower()
            elif local == "title" and child.text:
                # titles are not always present on rule-result
                pass
        if result not in {"pass", "fail", "error", "unknown", "notapplicable", "notchecked", "fixed"}:
            continue
        if result == "pass":
            finding_severity = "info"
        elif result == "fail":
            finding_severity = severity if severity in {"low", "medium", "high", "critical"} else "medium"
        else:
            finding_severity = "info"
        findings.append(
            FindingDraft(
                kind="compliance",
                severity=finding_severity,
                title=title[:300],
                target="local",
                detail=f"OpenSCAP rule {title} returned {result}.",
                result=result,
            )
        )
        if len(findings) >= 400:
            break
    return findings


class OscapAdapter(Adapter):
    name = "oscap"
    label = "CIS Benchmarks (OpenSCAP)"
    blurb = "Evaluate a local CIS benchmark profile with oscap and list pass and fail rules."
    install_hint = INSTALL_HINT

    def status(self) -> ToolStatus:
        path = shutil.which("oscap")
        if not path:
            return ToolStatus(self.name, self.label, False, "oscap is not on PATH.", self.install_hint)
        found = list_benchmarks()
        if not found:
            return ToolStatus(
                self.name,
                self.label,
                False,
                f"oscap is at {path}, but no benchmark XML is visible in the allowed directories.",
                self.install_hint,
            )
        return ToolStatus(
            self.name,
            self.label,
            True,
            f"oscap is at {path}. {len(found)} benchmark file(s) are visible.",
            self.install_hint,
        )

    def run(self, action: str, params: dict, entries: list, mode: str) -> AdapterResult:
        del entries
        if action != "eval":
            return AdapterResult(False, False, "Unknown OpenSCAP action.", error="OpenSCAP supports eval only.")
        profile = str(params.get("profile") or "")
        benchmark = str(params.get("benchmark") or "")
        if mode == "demo":
            if benchmark:
                try:
                    if Path(benchmark).is_absolute() or ".." in Path(benchmark).parts:
                        resolve_benchmark(benchmark)
                except ValueError as exc:
                    return AdapterResult(False, False, "Benchmark path was rejected.", error=str(exc))
            raw, findings, extra = demo_oscap(profile)
            return AdapterResult(
                True,
                True,
                f"Demo OpenSCAP profile {profile}: {extra['compliance']['pass']} pass, {extra['compliance']['fail']} fail.",
                raw_output=demo_banner() + raw,
                findings=findings,
                extra=extra,
            )
        if not shutil.which("oscap"):
            return AdapterResult(False, False, "OpenSCAP is not available.", error=self.install_hint, raw_output=self.install_hint)
        try:
            path = resolve_benchmark(benchmark)
        except ValueError as exc:
            return AdapterResult(False, False, "Benchmark file is missing.", error=str(exc) + "\n\n" + self.install_hint)
        job_id = str(params.get("_job_id") or "oscap")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", job_id):
            return AdapterResult(False, False, "OpenSCAP results path was rejected.", error="Invalid job id.")
        results = (get_settings().data_dir / "captures" / f"{job_id}-oscap.xml").resolve()
        root = (get_settings().data_dir / "captures").resolve()
        if results.parent != root:
            return AdapterResult(False, False, "OpenSCAP results path was rejected.", error="Invalid results path.")
        command = ["oscap", "xccdf", "eval", "--profile", profile, "--results", str(results), str(path)]
        code, out, err = run_command(command, timeout=180)
        raw = "$ " + " ".join(command) + "\n" + (out or "")
        if err:
            raw += "\n" + err
        if not results.is_file():
            return AdapterResult(
                False,
                False,
                "OpenSCAP did not write results.",
                error=(err or out or f"oscap exited {code}.").strip()[:2000],
                raw_output=raw,
            )
        try:
            findings = parse_oscap_results(results.read_text(encoding="utf-8", errors="replace"))
        except ValueError as exc:
            return AdapterResult(False, False, "OpenSCAP results could not be parsed.", error=str(exc), raw_output=raw)
        passed = sum(1 for finding in findings if finding.result == "pass")
        failed = sum(1 for finding in findings if finding.result == "fail")
        total = passed + failed
        score = round(100 * passed / total) if total else 0
        summary = f"OpenSCAP {profile}: {passed} pass, {failed} fail."
        return AdapterResult(
            True,
            False,
            summary,
            raw_output=raw,
            findings=findings,
            extra={"compliance": {"pass": passed, "fail": failed, "score": score, "profile": profile}, "exit_code": code},
        )
