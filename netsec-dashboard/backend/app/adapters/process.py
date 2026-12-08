from __future__ import annotations

import os
import signal
import subprocess

_DENIED_ENV = {
    "ADMIN_PASSWORD",
    "ADMIN_USERNAME",
    "GVM_PASSWORD",
    "GVM_USERNAME",
    "NESSUS_ACCESS_KEY",
    "NESSUS_SECRET_KEY",
    "NVD_API_KEY",
}


def tool_env() -> dict[str, str]:
    return {key: value for key, value in os.environ.items() if key not in _DENIED_ENV}


def run_command(cmd: list[str], timeout: int) -> tuple[int, str, str]:
    """Run a fixed argument list. Never invokes a shell."""
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=tool_env(),
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout)
        return proc.returncode if proc.returncode is not None else 0, out or "", err or ""
    except subprocess.TimeoutExpired:
        _terminate(proc)
        try:
            out, err = proc.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            _kill(proc)
            out, err = proc.communicate()
        note = "\nProcess stopped after the time limit."
        return 124, out or "", (err or "") + note


def _terminate(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        proc.terminate()


def _kill(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        proc.kill()
