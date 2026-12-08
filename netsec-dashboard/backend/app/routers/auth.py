from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_db
from app.models import SessionRow
from app.schemas import LoginIn
from app.security import (
    clear_failures,
    client_ip,
    new_session_token,
    passwords_match,
    record_failure,
    require_user,
    too_many_failures,
)
from app.services.jobs import write_audit
from app.util import as_utc, utcnow

router = APIRouter()


def current_user(request: Request, db: Session = Depends(get_db)) -> str:
    return require_user(request, db)


@router.post("/auth/login")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)) -> Response:
    settings = get_settings()
    ip = client_ip(request)
    if too_many_failures(ip):
        write_audit(
            db,
            actor="unknown",
            action="auth.login",
            target="",
            outcome="rate_limited",
            detail="Too many sign-in attempts.",
        )
        db.commit()
        raise HTTPException(status_code=429, detail="Too many attempts. Wait and try again.")
    if not passwords_match(body.username, body.password):
        record_failure(ip)
        write_audit(
            db,
            actor="unknown",
            action="auth.login",
            target="",
            outcome="failure",
            detail="Invalid credentials.",
        )
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid credentials")
    clear_failures(ip)
    for row in db.query(SessionRow).all():
        expires = as_utc(row.expires_at)
        if expires is not None and expires < utcnow():
            db.delete(row)
    now = utcnow()
    token = new_session_token()
    db.add(
        SessionRow(
            token=token,
            username=settings.admin_username,
            created_at=now,
            expires_at=now + timedelta(hours=settings.session_hours),
        )
    )
    write_audit(db, actor=settings.admin_username, action="auth.login", target="", outcome="success", detail="Signed in.")
    db.commit()
    response = JSONResponse({"username": settings.admin_username, "demo_mode": settings.demo_mode})
    response.set_cookie(
        settings.cookie_name,
        token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.session_hours * 3600,
        path="/",
    )
    return response


@router.post("/auth/logout")
def logout(request: Request, db: Session = Depends(get_db), user: str = Depends(current_user)) -> Response:
    settings = get_settings()
    token = request.cookies.get(settings.cookie_name, "")
    row = db.get(SessionRow, token) if token else None
    if row is not None:
        db.delete(row)
    write_audit(db, actor=user, action="auth.logout", target="", outcome="success", detail="Signed out.")
    db.commit()
    response = JSONResponse({"ok": True})
    response.delete_cookie(settings.cookie_name, path="/")
    return response


@router.get("/auth/me")
def me(user: str = Depends(current_user)) -> dict:
    settings = get_settings()
    return {"username": user, "demo_mode": settings.demo_mode}
