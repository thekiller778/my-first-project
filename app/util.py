from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone

from fastapi import Request

from .config import get_settings


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return uuid.uuid4().hex


def client_ip(request: Request) -> str:
    """Source address of the request.

    Behind our own reverse proxy (TRUST_PROXY=true) we use the LAST X-Forwarded-For
    entry, i.e. the address the proxy itself saw. Earlier entries are client-supplied.
    """
    if get_settings().trust_proxy:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[-1].strip()[:64]
    return (request.client.host if request.client else "unknown")[:64]


def user_agent(request: Request) -> str:
    return request.headers.get("user-agent", "")[:200]


def ua_hash(ua: str) -> str:
    return hashlib.sha256(ua.encode("utf-8", "ignore")).hexdigest()
