"""E-mailed one-time passcodes: short-lived, single-use, attempt-limited, purpose-bound."""
from __future__ import annotations

from datetime import timedelta
from typing import Literal

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from . import security
from .config import get_settings
from .models import OtpChallenge, User
from .util import new_id, utcnow

MAX_ATTEMPTS = 5
Result = Literal["ok", "bad", "locked"]


def issue(db: Session, user: User, purpose: str, *, ip: str, context: str | None = None) -> tuple[OtpChallenge, str]:
    """Create a challenge (invalidating older open ones for the same purpose/context)."""
    db.execute(
        update(OtpChallenge)
        .where(OtpChallenge.user_id == user.id, OtpChallenge.purpose == purpose,
               OtpChallenge.context == context, OtpChallenge.consumed.is_(False))
        .values(consumed=True)
    )
    code = security.new_otp()
    challenge = OtpChallenge(
        id=new_id(), user_id=user.id, purpose=purpose, context=context, ip=ip,
        expires_at=utcnow() + timedelta(seconds=get_settings().otp_ttl_seconds), code_digest="",
    )
    challenge.code_digest = security.otp_digest(challenge.id, code)
    db.add(challenge)
    return challenge, code


def latest_open(db: Session, user: User, purpose: str, context: str | None = None) -> OtpChallenge | None:
    return db.scalar(
        select(OtpChallenge)
        .where(OtpChallenge.user_id == user.id, OtpChallenge.purpose == purpose,
               OtpChallenge.context == context, OtpChallenge.consumed.is_(False))
        .order_by(OtpChallenge.created_at.desc()).limit(1)
    )


def verify(db: Session, challenge: OtpChallenge | None, code: str, *, purpose: str,
           context: str | None = None) -> Result:
    """Check a code. Every wrong guess is counted; after MAX_ATTEMPTS the challenge dies."""
    if (challenge is None or challenge.purpose != purpose or challenge.context != context
            or challenge.consumed or challenge.expires_at <= utcnow()):
        return "bad"
    if challenge.attempts >= MAX_ATTEMPTS:
        challenge.consumed = True
        db.commit()
        return "locked"
    challenge.attempts += 1
    if security.digests_equal(challenge.code_digest, security.otp_digest(challenge.id, code)):
        challenge.consumed = True
        db.commit()
        return "ok"
    if challenge.attempts >= MAX_ATTEMPTS:
        challenge.consumed = True
        db.commit()
        return "locked"
    db.commit()
    return "bad"
