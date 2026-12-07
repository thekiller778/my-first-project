"""Authentication / authorisation dependencies.

Error semantics used across the API:
  401  no valid session (missing, expired, revoked, tampered, or hijack suspected)
  403  authenticated but not allowed (wrong role, missing CSRF header, step-up needed)
  404  object does not exist OR is not yours (no information leak, attempt is logged)
  429  rate limit
"""
from __future__ import annotations

import hmac
from dataclasses import dataclass
from datetime import timedelta

import jwt
from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from . import security
from .config import get_settings
from .db import get_db
from .events import log_event
from .models import AuthSession, StepUpGrant, Submission, User
from .sessions import ACCESS_COOKIE, revoke
from .util import client_ip, ua_hash, user_agent, utcnow

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass
class Principal:
    user: User
    session: AuthSession
    claims: dict


def _unauthorized() -> HTTPException:
    return HTTPException(status_code=401, detail="Not authenticated")


def get_principal(request: Request, db: Session = Depends(get_db)) -> Principal:
    s = get_settings()
    ip, ua = client_ip(request), user_agent(request)

    token = request.cookies.get(ACCESS_COOKIE)
    if not token:
        raise _unauthorized()
    try:
        claims = security.decode_access_token(token)
    except jwt.PyJWTError as exc:
        # Expired tokens are routine (the client refreshes); anything else is suspicious.
        if not isinstance(exc, jwt.ExpiredSignatureError):
            log_event(db, "jwt_invalid", "warning", ip=ip, user_agent=ua, detail={"error": type(exc).__name__})
        raise _unauthorized() from None

    session = db.get(AuthSession, claims["sid"])
    now = utcnow()
    if session is None or session.revoked_at is not None or session.user_id != claims["sub"]:
        raise _unauthorized()
    if session.expires_at <= now:
        revoke(db, session, "expired")
        raise _unauthorized()
    if now - session.last_seen_at > timedelta(seconds=s.session_idle_seconds):
        revoke(db, session, "idle_timeout")
        raise _unauthorized()

    # Session binding: a stolen cookie replayed from another browser/network dies here.
    ua_changed = session.ua_hash != ua_hash(ua)
    ip_changed = s.bind_ip and session.ip != ip
    if ua_changed or ip_changed:
        revoke(db, session, "binding_mismatch")
        log_event(db, "session_hijack_suspected", "critical", user_id=session.user_id, ip=ip, user_agent=ua,
                  detail={"session": session.id[:8], "ua_changed": ua_changed, "ip_changed": ip_changed,
                          "original_ip": session.ip})
        raise _unauthorized()

    user = db.get(User, session.user_id)
    if user is None or not user.is_active:
        raise _unauthorized()

    if now - session.last_seen_at > timedelta(seconds=60):
        session.last_seen_at = now
        db.commit()

    if request.method not in SAFE_METHODS:
        header = request.headers.get("x-csrf-token", "")
        if not hmac.compare_digest(header, claims["csrf"]):
            log_event(db, "csrf_failed", "high", user_id=user.id, ip=ip, user_agent=ua,
                      detail={"path": request.url.path})
            raise HTTPException(status_code=403, detail="CSRF token missing or invalid")

    return Principal(user=user, session=session, claims=claims)


def require_role(*roles: str):
    def dependency(request: Request, principal: Principal = Depends(get_principal),
                   db: Session = Depends(get_db)) -> Principal:
        if principal.user.role not in roles:
            log_event(db, "forbidden_role", "warning", user_id=principal.user.id, ip=client_ip(request),
                      user_agent=user_agent(request), detail={"path": request.url.path, "role": principal.user.role})
            raise HTTPException(status_code=403, detail="Forbidden")
        return principal

    return dependency


def owned_submission(db: Session, principal: Principal, submission_id: str, request: Request) -> Submission:
    """Fetch a submission the caller owns; foreign or unknown ids both give 404."""
    submission = db.get(Submission, submission_id) if len(submission_id) == 32 else None
    if submission is None:
        raise HTTPException(status_code=404, detail="Submission not found")
    if submission.user_id != principal.user.id:
        log_event(db, "idor_attempt", "high", user_id=principal.user.id, ip=client_ip(request),
                  user_agent=user_agent(request), detail={"path": request.url.path})
        raise HTTPException(status_code=404, detail="Submission not found")
    return submission


def require_stepup(db: Session, principal: Principal, submission: Submission) -> None:
    grant = db.query(StepUpGrant).filter_by(session_id=principal.session.id, submission_id=submission.id).first()
    if grant is None or grant.expires_at <= utcnow():
        raise HTTPException(status_code=403, detail="step_up_required")
