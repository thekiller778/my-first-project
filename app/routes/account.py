from __future__ import annotations

import json
from datetime import timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from .. import audit, emails, mailer, security
from ..authflow import check_password
from ..db import get_db
from ..deps import Principal, get_principal
from ..events import log_event
from ..models import AuthSession, SecurityEvent
from ..ratelimit import rate_limit
from ..schemas import MarkReadIn, PasswordChangeIn, ProfileIn
from ..util import client_ip, user_agent, utcnow

router = APIRouter(prefix="/api/account", tags=["account"])


@router.patch("/profile")
def update_profile(body: ProfileIn, request: Request, principal: Principal = Depends(get_principal),
                   db: Session = Depends(get_db)):
    principal.user.full_name = body.full_name
    db.commit()
    audit.record(db, actor_id=principal.user.id, actor_role=principal.user.role, action="account.profile",
                 target=principal.user.id, ip=client_ip(request))
    return {"ok": True, "full_name": body.full_name}


@router.post("/password", dependencies=[Depends(rate_limit("pw_change", 10, 900))])
def change_password(body: PasswordChangeIn, request: Request, background: BackgroundTasks,
                    principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    user, ip, ua = principal.user, client_ip(request), user_agent(request)
    if not check_password(db, user, body.current_password, ip=ip, ua=ua, background=background,
                          context="password_change"):
        raise HTTPException(403, "Current password is incorrect.")
    problems = security.password_problems(body.new_password, email=user.email, name=user.full_name)
    if security.verify_password(user.password_hash, body.new_password):
        problems.append("The new password must differ from the current one.")
    if problems:
        raise HTTPException(422, {"password": problems})
    user.password_hash = security.hash_password(body.new_password)
    user.password_changed_at = utcnow()
    now = utcnow()
    db.execute(update(AuthSession).where(AuthSession.user_id == user.id, AuthSession.id != principal.session.id,
                                         AuthSession.revoked_at.is_(None))
               .values(revoked_at=now, revoked_reason="password_changed"))
    db.commit()
    log_event(db, "password_changed", "warning", user_id=user.id, ip=ip, user_agent=ua)
    audit.record(db, actor_id=user.id, actor_role=user.role, action="account.password", target=user.id, ip=ip)
    background.add_task(mailer.send, emails.password_changed(user.email, user.full_name))
    return {"ok": True}


# ---------------------------------------------------------------- sessions
@router.get("/sessions")
def list_sessions(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    rows = db.scalars(select(AuthSession).where(
        AuthSession.user_id == principal.user.id, AuthSession.revoked_at.is_(None),
        AuthSession.expires_at > utcnow()).order_by(AuthSession.last_seen_at.desc()))
    return [{"id": r.id, "ip": r.ip, "user_agent": r.user_agent, "created_at": r.created_at.isoformat(),
             "last_seen_at": r.last_seen_at.isoformat(), "current": r.id == principal.session.id} for r in rows]


@router.delete("/sessions/{session_id}")
def revoke_session(session_id: str, principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    target = db.get(AuthSession, session_id) if len(session_id) == 32 else None
    if target is None or target.user_id != principal.user.id:
        raise HTTPException(404, "Session not found")
    if target.revoked_at is None:
        target.revoked_at, target.revoked_reason = utcnow(), "user_revoked"
        db.commit()
    return {"ok": True}


@router.post("/sessions/revoke-others")
def revoke_others(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    result = db.execute(update(AuthSession).where(
        AuthSession.user_id == principal.user.id, AuthSession.id != principal.session.id,
        AuthSession.revoked_at.is_(None)).values(revoked_at=utcnow(), revoked_reason="user_revoked"))
    db.commit()
    return {"ok": True, "revoked": result.rowcount}


# ------------------------------------------------------------------ alerts
@router.get("/alerts")
def list_alerts(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    rows = db.scalars(select(SecurityEvent).where(SecurityEvent.user_id == principal.user.id)
                      .order_by(SecurityEvent.created_at.desc(), SecurityEvent.id.desc()).limit(100)).all()
    unread = db.scalar(select(func.count()).select_from(SecurityEvent).where(
        SecurityEvent.user_id == principal.user.id, SecurityEvent.read_at.is_(None),
        SecurityEvent.severity != "info")) or 0
    return {"unread": unread, "items": [
        {"id": r.id, "type": r.type, "severity": r.severity, "ip": r.ip, "user_agent": r.user_agent,
         "detail": json.loads(r.detail or "{}"), "created_at": r.created_at.isoformat(),
         "read": r.read_at is not None} for r in rows]}


@router.post("/alerts/read")
def mark_read(body: MarkReadIn, principal: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    stmt = update(SecurityEvent).where(SecurityEvent.user_id == principal.user.id, SecurityEvent.read_at.is_(None))
    if body.ids is not None:
        stmt = stmt.where(SecurityEvent.id.in_(body.ids[:200]))
    db.execute(stmt.values(read_at=utcnow()))
    db.commit()
    return {"ok": True}
