"""Password checking with per-account lockout, shared by login and submission step-up."""
from __future__ import annotations

from datetime import timedelta

from fastapi import BackgroundTasks
from sqlalchemy.orm import Session

from . import emails, mailer, security
from .events import log_event
from .models import User
from .util import utcnow

MAX_FAILED = 5
LOCK_MINUTES = 15
GENERIC_LOGIN_ERROR = "Invalid email or password, or the account is temporarily locked."


def check_password(db: Session, user: User, password: str, *, ip: str, ua: str,
                   background: BackgroundTasks, context: str = "login") -> bool:
    now = utcnow()
    if user.locked_until and user.locked_until > now:
        security.burn_password_check(password)
        return False
    if security.verify_password(user.password_hash, password):
        user.failed_logins = 0
        if user.password_hash and security.password_needs_rehash(user.password_hash):
            user.password_hash = security.hash_password(password)
        db.commit()
        return True
    user.failed_logins += 1
    locked = user.failed_logins >= MAX_FAILED
    if locked:
        user.locked_until = now + timedelta(minutes=LOCK_MINUTES)
        user.failed_logins = 0
    log_event(db, "account_locked" if locked else "login_failed", "high" if locked else "warning",
              user_id=user.id, ip=ip, user_agent=ua, detail={"context": context})
    if locked:
        # Sent inline: background tasks are discarded when the caller then raises a 401.
        mailer.send(emails.account_locked(user.email, user.full_name, LOCK_MINUTES))
    return False
