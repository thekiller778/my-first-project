
from __future__ import annotations

import json
import secrets
import string
from datetime import date, timedelta

from fastapi import APIRouter, BackgroundTasks, Body, Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import Response
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import agent, audit, emails, guardrails, mailer, otp, security, vault
from ..authflow import GENERIC_LOGIN_ERROR, check_password
from ..config import get_settings
from ..db import get_db
from ..deps import Principal, get_principal, owned_submission, require_stepup
from ..events import log_event
from ..models import (Document, Notification, OtpChallenge, StepUpGrant, Submission, SubmissionType)
from ..ratelimit import rate_limit
from ..schemas import STAGE_MODELS, DocKind, ExportIn, StageName, StartIn, StepUpVerifyIn
from ..util import client_ip, user_agent, utcnow

router = APIRouter(prefix="/api/submissions", tags=["submissions"])
REQUIRED_DOCS = ("passport_scan", "diploma", "photo")
FREE_TEXT = {"personal": ("address_line", "city"), "education": ("institution", "field_of_study", "statement")}
STAGES = ("personal", "education")


def _is_open(t: SubmissionType) -> bool:
    return t.is_open and (t.deadline is None or t.deadline >= date.today())


def _clean_errors(exc: ValidationError) -> list[dict]:
    return [
        {
            "field": ".".join(str(p) for p in e["loc"]),
            "message": e["msg"].removeprefix("Value error, "),
        }
        for e in exc.errors()
    ]


def _summary(db: Session, sub: Submission) -> dict:
    stype = db.get(SubmissionType, sub.type_id)
    docs = db.scalars(
        select(Document).where(Document.submission_id == sub.id)
    ).all()

    return {
        "id": sub.id,
        "type_code": stype.code,
        "title": stype.title,
        "status": sub.status,
        "reference": sub.reference,
        "updated_at": sub.updated_at.isoformat(),
        "submitted_at": sub.submitted_at.isoformat() if sub.submitted_at else None,
        "stages": {
            name: vault.stage_exists(db, sub.id, name)
            for name in STAGES
        },
        "documents": [
            {
                "kind": d.kind,
                "mime": d.mime,
                "size": d.size,
                "uploaded_at": d.created_at.isoformat(),
            }
            for d in docs
        ],
        "required_documents": list(REQUIRED_DOCS),
    }


@router.get("/types")
def list_types(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    mine = {
        s.type_id: s
        for s in db.scalars(
            select(Submission).where(
                Submission.user_id == principal.user.id
            )
        )
    }

    out = []
    for t in db.scalars(select(SubmissionType).order_by(SubmissionType.id)):
        sub = mine.get(t.id)
        out.append({
            "code": t.code,
            "title": t.title,
            "description": t.description,
            "open": _is_open(t),
            "deadline": t.deadline.isoformat() if t.deadline else None,
            "submission_id": sub.id if sub else None,
            "status": sub.status if sub else None,
            "reference": sub.reference if sub else None,
        })

    return out


# ---------------------------------------------------------------- step-up

@router.post("/start", dependencies=[Depends(rate_limit("stepup_start", 10, 300))])
def start(
    body: StartIn,
    request: Request,
    background: BackgroundTasks,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Opening a submission needs the password AND an e-mailed code again."""
    user, ip, ua = principal.user, client_ip(request), user_agent(request)

    if body.email != user.email or not check_password(
        db,
        user,
        body.password,
        ip=ip,
        ua=ua,
        background=background,
        context="submission_start",
    ):
        raise HTTPException(403, GENERIC_LOGIN_ERROR)

    stype = db.scalar(
        select(SubmissionType).where(
            SubmissionType.code == body.type_code
        )
    )

    if stype is None:
        raise HTTPException(404, "Unknown submission type")

    sub = db.scalar(
        select(Submission).where(
            Submission.user_id == user.id,
            Submission.type_id == stype.id,
        )
    )

    if sub is None:
        if not _is_open(stype):
            raise HTTPException(409, "This submission is closed.")

        sub = Submission(user_id=user.id, type_id=stype.id)
        db.add(sub)
        db.flush()

    challenge, code = otp.issue(
        db,
        user,
        "stepup",
        ip=ip,
        context=sub.id,
    )
    db.commit()

    background.add_task(
        mailer.send,
        emails.stepup_code(
            user.email,
            user.full_name,
            code,
            get_settings().otp_ttl_seconds // 60,
            stype.title,
        ),
    )

    return {
        "submission_id": sub.id,
        "challenge_id": challenge.id,
        "expires_in": get_settings().otp_ttl_seconds,
    }


@router.post("/{submission_id}/verify", dependencies=[Depends(rate_limit("stepup_verify", 15, 300))])
def verify(
    submission_id: str,
    body: StepUpVerifyIn,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    ip, ua = client_ip(request), user_agent(request)
    sub = owned_submission(db, principal, submission_id, request)

    challenge = db.get(OtpChallenge, body.challenge_id)
    if challenge is None or challenge.user_id != principal.user.id:
        raise HTTPException(400, "Invalid or expired code.")

    result = otp.verify(
        db,
        challenge,
        body.code,
        purpose="stepup",
        context=sub.id,
    )

    if result != "ok":
        log_event(
            db,
            "otp_lockout" if result == "locked" else "otp_failed",
            "high" if result == "locked" else "warning",
            user_id=principal.user.id,
            ip=ip,
            user_agent=ua,
            detail={"purpose": "stepup"},
        )
        raise HTTPException(400, "Invalid or expired code.")

    grant = db.scalar(
        select(StepUpGrant).where(
            StepUpGrant.session_id == principal.session.id,
            StepUpGrant.submission_id == sub.id,
        )
    )

    expires = utcnow() + timedelta(
        seconds=get_settings().stepup_ttl_seconds
    )

    if grant is None:
        db.add(
            StepUpGrant(
                session_id=principal.session.id,
                submission_id=sub.id,
                expires_at=expires,
            )
        )
    else:
        grant.expires_at = expires

    db.commit()

    audit.record(
        db,
        actor_id=principal.user.id,
        actor_role=principal.user.role,
        action="submission.open",
        target=sub.id,
        ip=ip,
    )

    return _summary(db, sub) | {
        "access_expires_in": get_settings().stepup_ttl_seconds
    }


@router.get("/{submission_id}")
def get_submission(
    submission_id: str,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    sub = owned_submission(db, principal, submission_id, request)

    grant = db.scalar(
        select(StepUpGrant).where(
            StepUpGrant.session_id == principal.session.id,
            StepUpGrant.submission_id == sub.id,
        )
    )

    unlocked = grant is not None and grant.expires_at > utcnow()

    return _summary(db, sub) | {"unlocked": unlocked}


# ------------------------------------------------------------------ stages

def _scan_free_text(
    db: Session,
    principal: Principal,
    request: Request,
    stage: str,
    data: dict,
) -> list[str]:
    """Returns suspicious fields and blocks dangerous prompt-injection text."""
    blocked, suspicious, worst = [], [], 0

    for name in FREE_TEXT[stage]:
        result = guardrails.scan(str(data.get(name, "")))
        worst = max(worst, result.score)

        if result.verdict == "blocked":
            blocked.append(name)
        elif result.verdict == "suspicious":
            suspicious.append(f"{stage}.{name}")

    ip, ua = client_ip(request), user_agent(request)

    if blocked:
        log_event(
            db,
            "prompt_injection_blocked",
            "high",
            user_id=principal.user.id,
            ip=ip,
            user_agent=ua,
            detail={"stage": stage, "fields": blocked, "score": worst},
        )

        raise HTTPException(
            422,
            {
                "fields": [
                    {
                        "field": field,
                        "message": (
                            "This text looks like instructions aimed at our "
                            "review system, so it was not saved. "
                            "Please describe your situation in plain words."
                        ),
                    }
                    for field in blocked
                ]
            },
        )

    if suspicious:
        log_event(
            db,
            "prompt_injection_suspected",
            "warning",
            user_id=principal.user.id,
            ip=ip,
            user_agent=ua,
            detail={"stage": stage, "fields": suspicious, "score": worst},
        )

    return suspicious


@router.get("/{submission_id}/stages/{stage}")
def read_stage(
    submission_id: str,
    stage: StageName,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    sub = owned_submission(db, principal, submission_id, request)
    require_stepup(db, principal, sub)

    data = vault.load_stage(db, sub.id, stage)
    if data:
        data.pop("_flags", None)

    return {"stage": stage, "data": data}


@router.put("/{submission_id}/stages/{stage}", dependencies=[Depends(rate_limit("stage_save", 60, 300))])
def save_stage(
    submission_id: str,
    stage: StageName,
    request: Request,
    body: dict = Body(...),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    sub = owned_submission(db, principal, submission_id, request)
    require_stepup(db, principal, sub)

    if sub.status != "draft":
        raise HTTPException(409, "A submitted file can no longer be edited.")

    try:
        data = STAGE_MODELS[stage].model_validate(body).model_dump(mode="json")
    except ValidationError as exc:
        raise HTTPException(422, {"fields": _clean_errors(exc)}) from None

    flags = _scan_free_text(db, principal, request, stage, data)
    if flags:
        data["_flags"] = flags

    vault.save_stage(db, sub.id, stage, data)
    sub.updated_at = utcnow()
    db.commit()

    audit.record(
        db,
        actor_id=principal.user.id,
        actor_role=principal.user.role,
        action="submission.stage_save",
        target=f"{sub.id}:{stage}",
        ip=client_ip(request),
    )

    return _summary(db, sub)


# --------------------------------------------------------------- documents

@router.post("/{submission_id}/documents/{kind}", dependencies=[Depends(rate_limit("upload", 30, 300))])
def upload(
    submission_id: str,
    kind: DocKind,
    request: Request,
    file: UploadFile = File(...),
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    s = get_settings()
    sub = owned_submission(db, principal, submission_id, request)
    require_stepup(db, principal, sub)

    if sub.status != "draft":
        raise HTTPException(409, "A submitted file can no longer be edited.")

    chunks, total = [], 0

    while chunk := file.file.read(64 * 1024):
        total += len(chunk)

        if total > s.max_upload_bytes:
            raise HTTPException(
                413,
                f"File too large (max {s.max_upload_bytes // (1024 * 1024)} MB).",
            )

        chunks.append(chunk)

    content = b"".join(chunks)
    ip, ua = client_ip(request), user_agent(request)
    mime = vault.sniff(content)

    problem = None

    if not content:
        problem = "The file is empty."
    elif mime is None:
        problem = "Only PDF, JPEG or PNG files are accepted."
    elif kind == "photo" and mime == "application/pdf":
        problem = "The photo must be a JPEG or PNG image."

    if problem:
        log_event(
            db,
            "upload_rejected",
            "warning",
            user_id=principal.user.id,
            ip=ip,
            user_agent=ua,
            detail={"kind": kind, "reason": problem, "size": total},
        )
        raise HTTPException(422, problem)

    try:
        # PDF sanitization takes place inside save_document,
        # before the file is encrypted and stored.
        vault.save_document(db, sub, kind, mime, content)

    except vault.PdfSanitizationError:
        problem = (
            "The PDF is malformed, encrypted, or cannot be safely sanitized."
        )

        log_event(
            db,
            "upload_rejected",
            "warning",
            user_id=principal.user.id,
            ip=ip,
            user_agent=ua,
            detail={"kind": kind, "reason": problem, "size": total},
        )

        raise HTTPException(422, problem) from None

    sub.updated_at = utcnow()
    db.commit()

    audit.record(
        db,
        actor_id=principal.user.id,
        actor_role=principal.user.role,
        action="document.upload",
        target=f"{sub.id}:{kind}",
        ip=ip,
        detail={"size": total},
    )

    return _summary(db, sub)


@router.delete("/{submission_id}/documents/{kind}")
def remove_document(
    submission_id: str,
    kind: DocKind,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    sub = owned_submission(db, principal, submission_id, request)
    require_stepup(db, principal, sub)

    if sub.status != "draft":
        raise HTTPException(409, "A submitted file can no longer be edited.")

    doc = db.scalar(
        select(Document).where(
            Document.submission_id == sub.id,
            Document.kind == kind,
        )
    )

    if doc is None:
        raise HTTPException(404, "Document not found")

    vault.delete_document(db, doc)
    db.commit()

    audit.record(
        db,
        actor_id=principal.user.id,
        actor_role=principal.user.role,
        action="document.delete",
        target=f"{sub.id}:{kind}",
        ip=client_ip(request),
    )

    return _summary(db, sub)


@router.post("/{submission_id}/documents/{kind}/export", dependencies=[Depends(rate_limit("export", 10, 300))])
def export_document(
    submission_id: str,
    kind: DocKind,
    body: ExportIn,
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    """Downloads are never plain files: they are re-encrypted with a passphrase."""
    sub = owned_submission(db, principal, submission_id, request)
    require_stepup(db, principal, sub)

    doc = db.scalar(
        select(Document).where(
            Document.submission_id == sub.id,
            Document.kind == kind,
        )
    )

    if doc is None:
        raise HTTPException(404, "Document not found")

    blob = security.export_protect(
        vault.read_document(doc),
        body.passphrase,
    )

    ip, ua = client_ip(request), user_agent(request)

    audit.record(
        db,
        actor_id=principal.user.id,
        actor_role=principal.user.role,
        action="document.export",
        target=f"{sub.id}:{kind}",
        ip=ip,
    )

    log_event(
        db,
        "document_exported",
        "info",
        user_id=principal.user.id,
        ip=ip,
        user_agent=ua,
        detail={"kind": kind},
    )

    return Response(
        blob,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{kind}.immenc"',
            "Cache-Control": "no-store",
        },
    )


# ------------------------------------------------------------------ submit

def _new_reference(db: Session) -> str:
    alphabet = string.ascii_uppercase + string.digits

    while True:
        ref = (
            f"IMM-{date.today().year}-"
            + "".join(secrets.choice(alphabet) for _ in range(6))
        )

        if db.scalar(
            select(Submission.id).where(
                Submission.reference == ref
            )
        ) is None:
            return ref


@router.post("/{submission_id}/submit", dependencies=[Depends(rate_limit("submit", 10, 300))])
def submit(
    submission_id: str,
    request: Request,
    background: BackgroundTasks,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
):
    s = get_settings()
    sub = owned_submission(db, principal, submission_id, request)
    require_stepup(db, principal, sub)

    if sub.status != "draft":
        raise HTTPException(409, "Already submitted.")

    stype = db.get(SubmissionType, sub.type_id)
    if not _is_open(stype):
        raise HTTPException(409, "This submission is closed.")

    personal = vault.load_stage(db, sub.id, "personal")
    education = vault.load_stage(db, sub.id, "education")

    kinds = {
        d.kind
        for d in db.scalars(
            select(Document).where(
                Document.submission_id == sub.id
            )
        )
    }

    missing = [
        name
        for name, value in (
            ("personal", personal),
            ("education", education),
        )
        if value is None
    ]

    missing += [
        f"document:{kind}"
        for kind in REQUIRED_DOCS
        if kind not in kinds
    ]

    if missing:
        raise HTTPException(422, {"missing": missing})

    report = agent.review(
        personal=personal,
        education=education,
        documents=kinds,
    )

    sub.agent_report = json.dumps(report.to_dict())
    sub.reference = _new_reference(db)
    sub.status = "submitted"
    sub.submitted_at = utcnow()
    sub.updated_at = utcnow()

    follow_up = utcnow() + timedelta(
        seconds=s.followup_delay_seconds
    )

    db.add(
        Notification(
            user_id=principal.user.id,
            submission_id=sub.id,
            kind="followup",
            due_at=follow_up,
        )
    )

    db.commit()

    audit.record(
        db,
        actor_id=principal.user.id,
        actor_role=principal.user.role,
        action="submission.submit",
        target=sub.id,
        ip=client_ip(request),
        detail={"reference": sub.reference},
    )

    log_event(
        db,
        "submission_registered",
        "info",
        user_id=principal.user.id,
        ip=client_ip(request),
        user_agent=user_agent(request),
        detail={"reference": sub.reference},
    )

    background.add_task(
        mailer.send,
        emails.submission_registered(
            principal.user.email,
            principal.user.full_name,
            stype.title,
            sub.reference,
            follow_up,
        ),
    )

    return _summary(db, sub) | {
        "follow_up_on": follow_up.date().isoformat()
    }
