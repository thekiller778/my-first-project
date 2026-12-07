"""Reviewer and administrator endpoints.

Least privilege:
  * reviewers see a triage queue WITHOUT personal data; to open a case they must give a reason,
    the access lasts 15 minutes, is audit-logged, and the applicant is notified;
  * reviewers never download documents; administrators never see submission contents at all;
  * administrators manage accounts and read monitoring data.
"""
from __future__ import annotations

import json
from datetime import timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .. import audit, emails, mailer, vault
from ..db import get_db
from ..deps import Principal, require_role
from ..events import log_event
from ..models import (AccessGrant, AuditLog, AuthSession, SecurityEvent, Submission, SubmissionType, User)
from ..schemas import AdminUserPatch, ReasonIn
from ..util import client_ip, user_agent, utcnow

router = APIRouter(prefix="/api", tags=["staff"])
ACCESS_MINUTES = 15


def _mask(value: str, keep: int = 3) -> str:
    return "•" * max(0, len(value) - keep) + value[-keep:]


@router.get("/staff/queue")
def queue(principal: Principal = Depends(require_role("reviewer")), db: Session = Depends(get_db)):
    rows = db.scalars(select(Submission).where(Submission.status == "submitted")
                      .order_by(Submission.submitted_at)).all()
    out = []
    for sub in rows:
        report = json.loads(sub.agent_report or "{}")
        out.append({"id": sub.id, "reference": sub.reference, "title": db.get(SubmissionType, sub.type_id).title,
                    "submitted_at": sub.submitted_at.isoformat(), "priority": report.get("priority"),
                    "completeness": report.get("completeness"), "flags": report.get("flags", [])})
    order = {"manual_only": 0, "attention": 1, "routine": 2}
    out.sort(key=lambda r: order.get(r["priority"], 3))
    return out


@router.post("/staff/submissions/{submission_id}/access")
def open_case(submission_id: str, body: ReasonIn, request: Request, background: BackgroundTasks,
              principal: Principal = Depends(require_role("reviewer")), db: Session = Depends(get_db)):
    sub = db.get(Submission, submission_id) if len(submission_id) == 32 else None
    if sub is None or sub.status != "submitted":
        raise HTTPException(404, "Submission not found")
    db.add(AccessGrant(reviewer_id=principal.user.id, submission_id=sub.id, reason=body.reason,
                       expires_at=utcnow() + timedelta(minutes=ACCESS_MINUTES)))
    db.commit()
    ip = client_ip(request)
    audit.record(db, actor_id=principal.user.id, actor_role="reviewer", action="staff.access_grant",
                 target=sub.id, ip=ip, detail={"reason": body.reason})
    owner = db.get(User, sub.user_id)
    log_event(db, "staff_access", "warning", user_id=owner.id, ip="", user_agent="",
              detail={"reference": sub.reference, "reason": body.reason, "minutes": ACCESS_MINUTES})
    background.add_task(mailer.send, emails.reviewer_access(owner.email, owner.full_name, sub.reference))
    return {"ok": True, "expires_in": ACCESS_MINUTES * 60}


@router.get("/staff/submissions/{submission_id}")
def read_case(submission_id: str, request: Request, principal: Principal = Depends(require_role("reviewer")),
              db: Session = Depends(get_db)):
    sub = db.get(Submission, submission_id) if len(submission_id) == 32 else None
    grant = db.scalar(select(AccessGrant).where(
        AccessGrant.reviewer_id == principal.user.id, AccessGrant.submission_id == submission_id,
        AccessGrant.expires_at > utcnow()).order_by(AccessGrant.id.desc())) if sub else None
    if sub is None or grant is None:
        raise HTTPException(403, "Access to this case has not been opened or has expired.")
    personal, education = vault.load_stage(db, sub.id, "personal") or {}, vault.load_stage(db, sub.id, "education") or {}
    for stage in (personal, education):
        stage.pop("_flags", None)
    if personal.get("passport_number"):
        personal["passport_number"] = _mask(personal["passport_number"])
    if personal.get("phone"):
        personal["phone"] = _mask(personal["phone"], 4)
    audit.record(db, actor_id=principal.user.id, actor_role="reviewer", action="staff.read_data",
                 target=sub.id, ip=client_ip(request))
    return {"reference": sub.reference, "personal": personal, "education": education,
            "report": json.loads(sub.agent_report or "{}"), "access_until": grant.expires_at.isoformat()}


# -------------------------------------------------------------------- admin
@router.get("/admin/users")
def users(principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)):
    return [{"id": u.id, "email": u.email, "full_name": u.full_name, "role": u.role, "is_active": u.is_active,
             "email_verified": u.email_verified, "created_at": u.created_at.isoformat(),
             "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None}
            for u in db.scalars(select(User).order_by(User.created_at))]


@router.patch("/admin/users/{user_id}")
def patch_user(user_id: str, body: AdminUserPatch, request: Request,
               principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)):
    target = db.get(User, user_id) if len(user_id) == 32 else None
    if target is None:
        raise HTTPException(404, "User not found")
    if target.id == principal.user.id:
        raise HTTPException(409, "You cannot change your own role or status.")
    changes = {}
    if body.role is not None and body.role != target.role:
        changes["role"] = [target.role, body.role]
        target.role = body.role
    if body.is_active is not None and body.is_active != target.is_active:
        changes["is_active"] = [target.is_active, body.is_active]
        target.is_active = body.is_active
        if not body.is_active:
            db.execute(update(AuthSession).where(AuthSession.user_id == target.id, AuthSession.revoked_at.is_(None))
                       .values(revoked_at=utcnow(), revoked_reason="account_disabled"))
    db.commit()
    if changes:
        audit.record(db, actor_id=principal.user.id, actor_role="admin", action="admin.user_update",
                     target=target.id, ip=client_ip(request), detail=changes)
    return {"ok": True}


@router.get("/admin/events")
def admin_events(principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)):
    rows = db.scalars(select(SecurityEvent).order_by(SecurityEvent.id.desc()).limit(200))
    return [{"id": r.id, "type": r.type, "severity": r.severity, "user_id": r.user_id, "ip": r.ip,
             "user_agent": r.user_agent, "detail": json.loads(r.detail or "{}"), "created_at": r.created_at.isoformat()}
            for r in rows]


@router.get("/admin/audit")
def admin_audit(principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)):
    rows = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(200))
    return [{"id": r.id, "ts": r.ts.isoformat(), "actor_id": r.actor_id, "actor_role": r.actor_role,
             "action": r.action, "target": r.target, "ip": r.ip, "detail": json.loads(r.detail or "{}")}
            for r in rows]


@router.get("/admin/audit/verify")
def admin_audit_verify(principal: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)):
    return audit.verify_chain(db)
