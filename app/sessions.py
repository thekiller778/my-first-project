"""Session lifecycle: creation, cookies, revocation."""
from __future__ import annotations

import secrets
from datetime import timedelta

from fastapi import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import security
from .config import get_settings
from .models import AuthSession, User
from .util import new_id, ua_hash, utcnow

MAX_SESSIONS_PER_USER = 8
_s = get_settings()
# __Host- needs Path=/ ; the refresh cookie is path-limited, so it uses __Secure-.
ACCESS_COOKIE = ("__Host-" if _s.cookie_secure else "") + "access_token"
REFRESH_COOKIE = ("__Secure-" if _s.cookie_secure else "") + "refresh_token"


def start_session(db: Session, user: User, *, ip: str, ua: str) -> tuple[AuthSession, str, str, str]:
    """Returns (session, refresh_token, access_token, csrf_token). Does not commit."""
    s = get_settings()
    now = utcnow()
    refresh = security.new_opaque_token()
    session = AuthSession(
        id=new_id(), user_id=user.id, refresh_digest=security.token_digest(refresh),
        ua_hash=ua_hash(ua), user_agent=ua[:200], ip=ip, created_at=now, last_seen_at=now,
        expires_at=now + timedelta(seconds=s.session_max_seconds),
    )
    db.add(session)
    active = list(db.scalars(
        select(AuthSession)
        .where(AuthSession.user_id == user.id, AuthSession.revoked_at.is_(None), AuthSession.expires_at > now)
        .order_by(AuthSession.created_at)
    ))
    for old in active[: max(0, len(active) - MAX_SESSIONS_PER_USER)]:
        old.revoked_at, old.revoked_reason = now, "too_many_sessions"
    csrf = secrets.token_urlsafe(24)
    access = security.issue_access_token(user_id=user.id, session_id=session.id, csrf=csrf,
                                         ttl_seconds=s.access_ttl_seconds)
    return session, refresh, access, csrf


def set_auth_cookies(response: Response, *, access: str, refresh: str) -> None:
    s = get_settings()
    response.set_cookie(ACCESS_COOKIE, access, max_age=s.access_ttl_seconds, httponly=True,
                        secure=s.cookie_secure, samesite="strict", path="/")
    response.set_cookie(REFRESH_COOKIE, refresh, max_age=s.session_max_seconds, httponly=True,
                        secure=s.cookie_secure, samesite="strict", path="/api/auth")


def clear_auth_cookies(response: Response) -> None:
    s = get_settings()
    response.delete_cookie(ACCESS_COOKIE, path="/", secure=s.cookie_secure, httponly=True, samesite="strict")
    response.delete_cookie(REFRESH_COOKIE, path="/api/auth", secure=s.cookie_secure, httponly=True, samesite="strict")


def revoke(db: Session, session: AuthSession, reason: str) -> None:
    if session.revoked_at is None:
        session.revoked_at = utcnow()
        session.revoked_reason = reason
        db.commit()
