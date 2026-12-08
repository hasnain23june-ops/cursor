from __future__ import annotations

import ipaddress
import re
import shutil
import signal
import subprocess
import threading
from pathlib import Path

from app.adapters.base import Adapter, AdapterResult, FindingDraft, ToolStatus
from app.adapters.demo_samples import demo_banner, demo_packets
from app.adapters.process import tool_env
from app.config import get_settings
from app.scope import ScopeItem, classify_target

INSTALL_HINT = (
    "tshark is not on PATH.\n"
    "Install on Kali or Debian: sudo apt install tshark\n"
    "Captures use a filter built only from in-scope addresses. "
    "Packet injection is not available. Opening an interface usually requires the wireshark group or root."
)

_IFACE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,31}$")


class CaptureControl:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._procs: dict[str, subprocess.Popen] = {}
        self._stops: dict[str, threading.Event] = {}

    def begin(self, job_id: str) -> threading.Event:
        event = threading.Event()
        with self._lock:
            self._stops[job_id] = event
        return event

    def attach(self, job_id: str, proc: subprocess.Popen) -> None:
        with self._lock:
            self._procs[job_id] = proc

    def request_stop(self, job_id: str) -> bool:
        with self._lock:
            event = self._stops.get(job_id)
            proc = self._procs.get(job_id)
        if event is None and proc is None:
            return False
        if event is not None:
            event.set()
        if proc is not None and proc.poll() is None:
            try:
                signal_killpg(proc, signal.SIGTERM)
            except ProcessLookupError:
                pass
        return True

    def finish(self, job_id: str) -> None:
        with self._lock:
            self._procs.pop(job_id, None)
            self._stops.pop(job_id, None)

    def stop_all(self) -> None:
        with self._lock:
            ids = list(self._stops)
        for job_id in ids:
            self.request_stop(job_id)


def signal_killpg(proc: subprocess.Popen, sig: int) -> None:
    import os

    os.killpg(proc.pid, sig)


CAPTURES = CaptureControl()


def build_bpf(targets: list[str]) -> str:
    parts: list[str] = []
    for target in targets:
        kind, parsed = classify_target(target)
        if kind == "ip":
            parts.append(f"host {parsed}")
        elif kind == "cidr":
            network = parsed
            if not isinstance(network, ipaddress.IPv4Network):
                raise ValueError("Capture filters support IPv4 networks and individual IP addresses.")
            parts.append(f"net {network.network_address}/{network.prefixlen}")
        else:
            raise ValueError("Packet capture accepts in-scope IP addresses and IPv4 CIDRs, not hostnames.")
    if not parts:
        raise ValueError("A capture needs at least one in-scope address.")
    return " or ".join(parts)


def _iface(value: str) -> str:
    if not _IFACE.match(value or ""):
        raise ValueError("Choose an interface name such as eth0.")
    return value


def _pcap_path(job_id: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", job_id):
        raise ValueError("Invalid capture id.")
    root = (get_settings().data_dir / "captures").resolve()
    root.mkdir(parents=True, exist_ok=True)
    path = (root / f"{job_id}.pcap").resolve()
    if path.parent != root:
        raise ValueError("Invalid capture path.")
    return path


def list_interfaces() -> dict:
    if not shutil.which("tshark"):
        return {"source": "unavailable", "interfaces": [], "install_hint": INSTALL_HINT}
    from app.adapters.process import run_command

    _code, out, err = run_command(["tshark", "-D"], timeout=8)
    interfaces = []
    for line in out.splitlines():
        match = re.match(r"^\d+\.\s+(\S+)", line.strip())
        if match and _IFACE.match(match.group(1)):
            interfaces.append({"name": match.group(1), "description": line.strip()[:160]})
    if not interfaces and err:
        return {"source": "error", "interfaces": [], "install_hint": INSTALL_HINT, "detail": err.strip()[:400]}
    return {"source": "tshark", "interfaces": interfaces, "install_hint": INSTALL_HINT}


def _parse_fields(text: str) -> list[dict]:
    packets = []
    for line in text.splitlines():
        cols = line.split("\t")
        if len(cols) < 6:
            continue
        packets.append(
            {
                "n": cols[0],
                "time": cols[1],
                "src": cols[2],
                "dst": cols[3],
                "protocols": cols[4],
                "length": cols[5],
                "info": cols[6] if len(cols) > 6 else "",
            }
        )
    return packets[:200]


def _parse_phs(text: str) -> list[dict]:
    stats = []
    for line in text.splitlines():
        match = re.search(r"([A-Za-z0-9_.-]+)\s+frames:(\d+)\s+bytes:(\d+)", line)
        if match:
            stats.append({"name": match.group(1), "frames": int(match.group(2)), "bytes": int(match.group(3))})
    return stats[:40]


class TsharkAdapter(Adapter):
    name = "tshark"
    label = "Wireshark / tshark"
    blurb = "Start and stop a capture on one interface, then list packets and protocol totals. The filter is built from the saved scope. There is no packet injection."
    install_hint = INSTALL_HINT

    def status(self) -> ToolStatus:
        path = shutil.which("tshark")
        if not path:
            return ToolStatus(self.name, self.label, False, "tshark is not on PATH.", self.install_hint)
        return ToolStatus(self.name, self.label, True, f"Found at {path}.", self.install_hint)

    def run(self, action: str, params: dict, entries: list[ScopeItem], mode: str) -> AdapterResult:
        del entries
        if action != "capture":
            return AdapterResult(False, False, "Unknown tshark action.", error="tshark supports the capture action only.")
        job_id = str(params.get("_job_id") or "")
        try:
            interface = _iface(str(params.get("interface") or ""))
            duration = int(params.get("duration") or 15)
            limit = int(params.get("packet_limit") or 200)
            bpf = build_bpf(list(params.get("targets") or []))
        except (ValueError, TypeError) as exc:
            return AdapterResult(False, False, "Capture parameters were rejected.", error=str(exc))
        if mode == "demo":
            return self._demo(job_id, interface, duration, bpf, list(params.get("targets") or []))
        if not shutil.which("tshark"):
            return AdapterResult(False, False, "tshark is not available.", error=self.install_hint, raw_output=self.install_hint)
        try:
            path = _pcap_path(job_id or "capture")
        except ValueError as exc:
            return AdapterResult(False, False, "Capture path was rejected.", error=str(exc))
        command = [
            "tshark",
            "-i",
            interface,
            "-a",
            f"duration:{duration}",
            "-c",
            str(limit),
            "-f",
            bpf,
            "-w",
            str(path),
        ]
        stop = CAPTURES.begin(job_id or path.stem)
        proc = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=tool_env(),
            start_new_session=True,
        )
        CAPTURES.attach(job_id or path.stem, proc)
        try:
            try:
                _out, err = proc.communicate(timeout=duration + 8)
            except subprocess.TimeoutExpired:
                signal_killpg(proc, signal.SIGTERM)
                _out, err = proc.communicate(timeout=3)
            stopped = stop.is_set()
            packets, protocols, read_err = _read_capture(path)
        finally:
            CAPTURES.finish(job_id or path.stem)
        if not path.is_file() or path.stat().st_size == 0:
            message = (err or read_err or "tshark did not write a capture.").strip()
            return AdapterResult(
                False,
                False,
                "Capture failed.",
                error=message[:2000],
                raw_output="$ " + " ".join(command) + "\n" + message,
            )
        summary = f"{'Stopped by operator. ' if stopped else ''}{len(packets)} packet(s) on {interface}."
        finding = FindingDraft(
            kind="capture",
            severity="info",
            title=f"Capture on {interface}",
            detail=summary + f" Filter: {bpf}",
            result="stopped" if stopped else "complete",
        )
        raw = "$ " + " ".join(command) + "\n" + summary + "\n"
        if read_err:
            raw += read_err + "\n"
        return AdapterResult(
            True,
            False,
            summary,
            raw_output=raw,
            findings=[finding],
            extra={"packets": packets, "protocols": protocols, "filter": bpf, "interface": interface, "stopped": stopped},
        )

    def _demo(self, job_id: str, interface: str, duration: int, bpf: str, targets: list[str]) -> AdapterResult:
        stop = CAPTURES.begin(job_id or "demo")
        # Short waits keep the stop button real without holding a reviewer on a long timer.
        wait = min(max(duration, 1), 3)
        stopped = stop.wait(timeout=wait if duration > 0 else 0.05)
        CAPTURES.finish(job_id or "demo")
        packets, protocols = demo_packets(targets)
        summary = f"{'Stopped by operator. ' if stopped else ''}Demo capture, {len(packets)} sample packet(s) on {interface}."
        raw = demo_banner() + f"tshark -i {interface} -f {bpf!r} (sample)\n" + "\n".join(
            f"{p['n']}\t{p['src']} -> {p['dst']}\t{p['info']}" for p in packets
        )
        return AdapterResult(
            True,
            True,
            summary,
            raw_output=raw + "\n",
            findings=[
                FindingDraft(
                    kind="capture",
                    severity="info",
                    title=f"Sample capture on {interface}",
                    detail="No interface was opened. The packet list is fabricated for review and stays inside the requested targets.",
                    result="stopped" if stopped else "complete",
                )
            ],
            extra={"packets": packets, "protocols": protocols, "filter": bpf, "interface": interface, "stopped": stopped},
        )


def _read_capture(path: Path) -> tuple[list[dict], list[dict], str]:
    from app.adapters.process import run_command

    code, out, err = run_command(
        [
            "tshark",
            "-r",
            str(path),
            "-c",
            "200",
            "-T",
            "fields",
            "-E",
            "separator=\t",
            "-e",
            "frame.number",
            "-e",
            "frame.time_relative",
            "-e",
            "ip.src",
            "-e",
            "ip.dst",
            "-e",
            "_ws.col.Protocol",
            "-e",
            "frame.len",
            "-e",
            "_ws.col.Info",
        ],
        timeout=30,
    )
    packets = _parse_fields(out)
    _scode, stats_out, stats_err = run_command(["tshark", "-r", str(path), "-q", "-z", "io,phs"], timeout=30)
    protocols = _parse_phs(stats_out)
    errors = " ".join(part.strip() for part in (err, stats_err) if part and code not in {0}).strip()
    return packets, protocols, errors[:500]
