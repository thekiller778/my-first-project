"""Tamper-evident audit trail (hash chain keyed with a server secret)."""
from __future__ import annotations

import hashlib
import hmac
import json
import threading

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import AuditLog
from .security import audit_key
from .util import utcnow

_GENESIS = "0" * 64
_lock = threading.Lock()


def _entry_hash(prev_hash: str, row: AuditLog) -> str:
    payload = json.dumps(
        {
            "ts": row.ts.isoformat(), "actor_id": row.actor_id, "actor_role": row.actor_role,
            "action": row.action, "target": row.target, "ip": row.ip, "detail": row.detail,
        },
        sort_keys=True, separators=(",", ":"),
    )
    return hmac.new(audit_key(), (prev_hash + payload).encode(), hashlib.sha256).hexdigest()


def record(
    db: Session,
    *,
    actor_id: str | None,
    actor_role: str,
    action: str,
    target: str = "",
    ip: str = "",
    detail: dict | None = None,
) -> None:
    """Append an entry and commit (together with anything else pending in `db`)."""
    with _lock:
        last = db.scalar(select(AuditLog).order_by(AuditLog.id.desc()).limit(1))
        prev = last.hash if last else _GENESIS
        row = AuditLog(
            ts=utcnow(), actor_id=actor_id, actor_role=actor_role, action=action,
            target=target[:80], ip=ip[:64], detail=json.dumps(detail or {}, sort_keys=True),
            prev_hash=prev, hash="",
        )
        row.hash = _entry_hash(prev, row)
        db.add(row)
        db.commit()


def verify_chain(db: Session) -> dict:
    prev = _GENESIS
    count = 0
    for row in db.scalars(select(AuditLog).order_by(AuditLog.id)):
        count += 1
        if row.prev_hash != prev or not hmac.compare_digest(row.hash, _entry_hash(prev, row)):
            return {"ok": False, "checked": count, "first_bad_id": row.id}
        prev = row.hash
    return {"ok": True, "checked": count, "first_bad_id": None}
