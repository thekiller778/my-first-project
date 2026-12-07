from __future__ import annotations

import secrets
from datetime import timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import emails, mailer, otp, security
from ..authflow import GENERIC_LOGIN_ERROR, check_password
from ..config import get_settings
from ..db import get_db
from ..deps import Principal, get_principal
from ..events import log_event
from ..models import AuthSession, OtpChallenge, User
from ..ratelimit import limiter, rate_limit
from ..schemas import LoginIn, LoginVerifyIn, RegisterCompleteIn, RegisterStartIn
from ..sessions import (ACCESS_COOKIE, REFRESH_COOKIE, clear_auth_cookies, revoke, set_auth_cookies,
                        start_session)
from ..util import client_ip, ua_hash, user_agent, utcnow

router = APIRouter(prefix="/api/auth", tags=["auth"])
BAD_CODE = "Invalid or expired code."


def _can_mail(email: str) -> bool:
    """Per-address throttle so the portal cannot be used to flood someone's inbox."""
    allowed, _, _ = limiter.check(f"mail:{email}", 6, 3600)
    return allowed


def public_user(user: User) -> dict:
    return {"id": user.id, "email": user.email, "full_name": user.full_name, "role": user.role,
            "created_at": user.created_at.isoformat()}


# ------------------------------------------------------------ registration
@router.post("/register/start", status_code=202, dependencies=[Depends(rate_limit("register", 8, 3600))])
def register_start(body: RegisterStartIn, request: Request, background: BackgroundTasks,
                   db: Session = Depends(get_db)):
    ip, ua = client_ip(request), user_agent(request)
    user = db.scalar(select(User).where(User.email == body.email))
    if user and user.email_verified:
        log_event(db, "registration_attempt_existing", "info", user_id=user.id, ip=ip, user_agent=ua)
        if _can_mail(body.email):
            background.add_task(mailer.send, emails.account_exists(user.email))
    else:
        if user is None:
            user = User(email=body.email, full_name=body.full_name)
            db.add(user)
            db.flush()
        else:
            user.full_name = body.full_name
        _, code = otp.issue(db, user, "register", ip=ip)
        db.commit()
        if _can_mail(body.email):
            background.add_task(mailer.send, emails.verification_code(
                user.email, user.full_name, code, get_settings().otp_ttl_seconds // 60))
    return {"ok": True, "message": "If the address can be registered, a code was sent to it."}


@router.post("/register/complete", dependencies=[Depends(rate_limit("register_done", 10, 900))])
def register_complete(body: RegisterCompleteIn, request: Request, db: Session = Depends(get_db)):
    ip, ua = client_ip(request), user_agent(request)
    user = db.scalar(select(User).where(User.email == body.email))
    if user is None or user.email_verified:
        security.burn_password_check(body.password)
        raise HTTPException(400, BAD_CODE)
    problems = security.password_problems(body.password, email=user.email, name=user.full_name)
    if problems:
        raise HTTPException(422, {"password": problems})
    result = otp.verify(db, otp.latest_open(db, user, "register"), body.code, purpose="register")
    if result != "ok":
        log_event(db, "otp_failed", "warning", user_id=user.id, ip=ip, user_agent=ua, detail={"purpose": "register"})
        raise HTTPException(400, BAD_CODE)
    user.password_hash = security.hash_password(body.password)
    user.email_verified = True
    user.password_changed_at = utcnow()
    db.commit()
    log_event(db, "account_created", "info", user_id=user.id, ip=ip, user_agent=ua)
    return {"ok": True}


# ------------------------------------------------------------------- login
@router.post("/login", dependencies=[Depends(rate_limit("login", 15, 60))])
def login(body: LoginIn, request: Request, background: BackgroundTasks, db: Session = Depends(get_db)):
    ip, ua = client_ip(request), user_agent(request)
    user = db.scalar(select(User).where(User.email == body.email))
    if user is None or not user.email_verified or not user.is_active:
        security.burn_password_check(body.password)
        log_event(db, "login_failed", "warning", ip=ip, user_agent=ua, detail={"reason": "unknown_account"})
        raise HTTPException(401, GENERIC_LOGIN_ERROR)
    if not check_password(db, user, body.password, ip=ip, ua=ua, background=background):
        raise HTTPException(401, GENERIC_LOGIN_ERROR)
    challenge, code = otp.issue(db, user, "login", ip=ip)
    db.commit()
    if _can_mail(user.email):
        background.add_task(mailer.send, emails.login_code(
            user.email, user.full_name, code, get_settings().otp_ttl_seconds // 60))
    return {"challenge_id": challenge.id, "expires_in": get_settings().otp_ttl_seconds}


@router.post("/login/verify", dependencies=[Depends(rate_limit("login_verify", 15, 60))])
def login_verify(body: LoginVerifyIn, request: Request, response: Response, background: BackgroundTasks,
                 db: Session = Depends(get_db)):
    ip, ua = client_ip(request), user_agent(request)
    challenge = db.get(OtpChallenge, body.challenge_id)
    user = db.get(User, challenge.user_id) if challenge and challenge.purpose == "login" else None
    if user is None or not user.is_active:
        raise HTTPException(400, BAD_CODE)
    result = otp.verify(db, challenge, body.code, purpose="login")
    if result != "ok":
        log_event(db, "otp_lockout" if result == "locked" else "otp_failed", "high" if result == "locked" else "warning",
                  user_id=user.id, ip=ip, user_agent=ua, detail={"purpose": "login"})
        raise HTTPException(400, BAD_CODE)

    known_device = db.scalar(select(AuthSession.id).where(
        AuthSession.user_id == user.id, AuthSession.ua_hash == ua_hash(ua)).limit(1)) is not None
    had_sessions = db.scalar(select(AuthSession.id).where(AuthSession.user_id == user.id).limit(1)) is not None
    session, refresh, access, csrf = start_session(db, user, ip=ip, ua=ua)
    user.last_login_at = utcnow()
    db.commit()
    log_event(db, "login_success", "info", user_id=user.id, ip=ip, user_agent=ua)
    if had_sessions and not known_device:
        log_event(db, "new_device_login", "warning", user_id=user.id, ip=ip, user_agent=ua)
        background.add_task(mailer.send, emails.new_device(user.email, user.full_name, ip, utcnow()))
    set_auth_cookies(response, access=access, refresh=refresh)
    return {"csrf": csrf, "user": public_user(user)}


# ----------------------------------------------------------------- refresh
@router.post("/refresh", dependencies=[Depends(rate_limit("refresh", 60, 60))])
def refresh(request: Request, response: Response, db: Session = Depends(get_db)):
    s = get_settings()
    ip, ua = client_ip(request), user_agent(request)
    if request.headers.get("x-requested-with") != "portal":
        raise HTTPException(403, "Forbidden")
    token = request.cookies.get(REFRESH_COOKIE)
    if not token:
        raise HTTPException(401, "Not authenticated")
    digest = security.token_digest(token)
    session = db.scalar(select(AuthSession).where(AuthSession.refresh_digest == digest))
    now = utcnow()
    if session is None:
        reused = db.scalar(select(AuthSession).where(AuthSession.prev_refresh_digest == digest))
        if reused is not None and reused.revoked_at is None:
            # An old refresh token came back. Within a few seconds it is a race between two tabs;
            # later it means the token was stolen, so the whole session is killed.
            if reused.rotated_at is None or now - reused.rotated_at > timedelta(seconds=10):
                revoke(db, reused, "refresh_reuse")
                log_event(db, "refresh_token_reuse", "critical", user_id=reused.user_id, ip=ip, user_agent=ua,
                          detail={"session": reused.id[:8]})
        clear_auth_cookies(response)
        raise HTTPException(401, "Not authenticated")
    if (session.revoked_at is not None or session.expires_at <= now
            or now - session.last_seen_at > timedelta(seconds=s.session_idle_seconds)):
        clear_auth_cookies(response)
        raise HTTPException(401, "Not authenticated")
    ua_changed = session.ua_hash != ua_hash(ua)
    ip_changed = s.bind_ip and session.ip != ip
    if ua_changed or ip_changed:
        revoke(db, session, "binding_mismatch")
        log_event(db, "session_hijack_suspected", "critical", user_id=session.user_id, ip=ip, user_agent=ua,
                  detail={"session": session.id[:8], "ua_changed": ua_changed, "ip_changed": ip_changed,
                          "original_ip": session.ip, "via": "refresh"})
        clear_auth_cookies(response)
        raise HTTPException(401, "Not authenticated")
    user = db.get(User, session.user_id)
    if user is None or not user.is_active:
        raise HTTPException(401, "Not authenticated")

    new_refresh = security.new_opaque_token()
    session.prev_refresh_digest, session.rotated_at = session.refresh_digest, now
    session.refresh_digest = security.token_digest(new_refresh)
    session.last_seen_at = now
    db.commit()
    csrf = secrets.token_urlsafe(24)
    access = security.issue_access_token(user_id=user.id, session_id=session.id, csrf=csrf,
                                         ttl_seconds=s.access_ttl_seconds)
    set_auth_cookies(response, access=access, refresh=new_refresh)
    return {"csrf": csrf, "user": public_user(user)}


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    if request.headers.get("x-requested-with") != "portal":
        raise HTTPException(403, "Forbidden")
    token = request.cookies.get(ACCESS_COOKIE)
    if token:
        claims = security.decode_access_token_allow_expired(token)
        if claims:
            session = db.get(AuthSession, claims["sid"])
            if session is not None:
                revoke(db, session, "logout")
    clear_auth_cookies(response)
    return {"ok": True}


@router.get("/me")
def me(principal: Principal = Depends(get_principal)):
    return {"csrf": principal.claims["csrf"], "user": public_user(principal.user)}
