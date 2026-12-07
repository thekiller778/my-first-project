"""Security events: what users see in their Alerts page and what admins monitor."""
from __future__ import annotations

import json

from sqlalchemy.orm import Session

from .models import SecurityEvent
from .util import utcnow


def log_event(
    db: Session,
    type_: str,
    severity: str,
    *,
    user_id: str | None = None,
    ip: str | None = None,
    user_agent: str | None = None,
    detail: dict | None = None,
) -> SecurityEvent:
    """Record an event and commit immediately (so it survives a failing request).

    `detail` must never contain secrets, codes or submitted personal data.
    """
    event = SecurityEvent(
        user_id=user_id,
        type=type_,
        severity=severity,
        ip=(ip or "")[:64],
        user_agent=(user_agent or "")[:200],
        detail=json.dumps(detail or {}, sort_keys=True, default=str)[:2000],
        created_at=utcnow(),
    )
    db.add(event)
    db.commit()
    return event
