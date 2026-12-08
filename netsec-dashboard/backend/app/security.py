from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time

from fastapi import HTTPException, Request
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import SessionRow
from app.util import as_utc, utcnow

_lock = threading.Lock()
_failures: dict[str, list[float]] = {}
_WINDOW_SECONDS = 600
_MAX_FAILURES = 8


def passwords_match(username: str, password: str) -> bool:
    settings = get_settings()
    presented = hashlib.sha256(username.encode()).digest() + hashlib.sha256(password.encode()).digest()
    expected = hashlib.sha256(settings.admin_username.encode()).digest() + hashlib.sha256(
        settings.admin_password.encode()
    ).digest()
    return hmac.compare_digest(presented, expected)


def new_session_token() -> str:
    return secrets.token_hex(32)


def client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def too_many_failures(ip: str) -> bool:
    now = time.monotonic()
    with _lock:
        stamps = [stamp for stamp in _failures.get(ip, []) if now - stamp < _WINDOW_SECONDS]
        _failures[ip] = stamps
        return len(stamps) >= _MAX_FAILURES


def record_failure(ip: str) -> None:
    now = time.monotonic()
    with _lock:
        stamps = [stamp for stamp in _failures.get(ip, []) if now - stamp < _WINDOW_SECONDS]
        stamps.append(now)
        _failures[ip] = stamps


def clear_failures(ip: str) -> None:
    with _lock:
        _failures.pop(ip, None)


def reset_rate_limit() -> None:
    with _lock:
        _failures.clear()


def scrub(text: str) -> str:
    if not text:
        return ""
    settings = get_settings()
    redacted = text
    for secret in (
        settings.admin_password,
        settings.gvm_password,
        settings.nessus_access_key,
        settings.nessus_secret_key,
        settings.nvd_api_key,
    ):
        if secret and len(secret) >= 4 and secret in redacted:
            redacted = redacted.replace(secret, "[redacted]")
    return redacted


def enforce_csrf(request: Request) -> None:
    """Block cross-site browser requests that carry the session cookie.

    Same-origin and same-site fetches are allowed so the Vite dev server (a
    different port) and the packaged console both work. Non-browser clients
    that send neither Sec-Fetch-Site nor Origin are allowed.
    """
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return
    site = request.headers.get("sec-fetch-site")
    if site is not None:
        if site.lower() not in {"same-origin", "same-site", "none"}:
            raise PermissionError("cross-site")
        return
    origin = request.headers.get("origin")
    if not origin or origin == "null":
        return
    expected_hosts = {request.url.netloc, request.headers.get("host", "")}
    origin_host = origin.split("://", 1)[-1].split("/", 1)[0]
    if origin_host not in expected_hosts:
        raise PermissionError("origin")


def require_user(request: Request, db: Session) -> str:
    settings = get_settings()
    token = request.cookies.get(settings.cookie_name, "")
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    row = db.get(SessionRow, token)
    expires = as_utc(row.expires_at) if row is not None else None
    if row is None or expires is None or expires < utcnow():
        raise HTTPException(status_code=401, detail="Session expired")
    return row.username
