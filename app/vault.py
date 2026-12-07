"""Encrypted storage for stage data (in the DB) and documents (files in the vault)."""
from __future__ import annotations

import json
import os
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import security
from .config import get_settings
from .models import Document, StageData, Submission
from .util import new_id, utcnow


def _stage_aad(submission_id: str, stage: str) -> bytes:
    return f"stage:{submission_id}:{stage}".encode()


def _doc_aad(submission_id: str, kind: str, file_id: str) -> bytes:
    return f"doc:{submission_id}:{kind}:{file_id}".encode()


def save_stage(db: Session, submission_id: str, stage: str, data: dict) -> None:
    sealed = security.seal(json.dumps(data, separators=(",", ":")).encode(), _stage_aad(submission_id, stage))
    row = db.scalar(select(StageData).where(StageData.submission_id == submission_id, StageData.stage == stage))
    if row is None:
        row = StageData(submission_id=submission_id, stage=stage)
        db.add(row)
    row.ciphertext, row.nonce = sealed.ciphertext, sealed.nonce
    row.wrapped_dek, row.dek_nonce, row.key_version = sealed.wrapped_dek, sealed.dek_nonce, sealed.key_version
    row.updated_at = utcnow()


def load_stage(db: Session, submission_id: str, stage: str) -> dict | None:
    row = db.scalar(select(StageData).where(StageData.submission_id == submission_id, StageData.stage == stage))
    if row is None:
        return None
    sealed = security.Sealed(row.ciphertext, row.nonce, row.wrapped_dek, row.dek_nonce, row.key_version)
    return json.loads(security.unseal(sealed, _stage_aad(submission_id, stage)))


def stage_exists(db: Session, submission_id: str, stage: str) -> bool:
    return db.scalar(select(StageData.id).where(StageData.submission_id == submission_id,
                                                StageData.stage == stage)) is not None


def _path(file_id: str):
    if not re.fullmatch(r"[0-9a-f]{32}", file_id):
        raise ValueError("bad file id")
    return get_settings().vault_dir / file_id


def save_document(db: Session, submission: Submission, kind: str, mime: str, content: bytes) -> Document:
    old = db.scalar(select(Document).where(Document.submission_id == submission.id, Document.kind == kind))
    if old is not None:
        delete_document(db, old)
        db.flush()
    file_id = new_id()
    sealed = security.seal(content, _doc_aad(submission.id, kind, file_id))
    fd = os.open(_path(file_id), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(sealed.ciphertext)
    doc = Document(submission_id=submission.id, kind=kind, file_id=file_id, mime=mime, size=len(content),
                   nonce=sealed.nonce, wrapped_dek=sealed.wrapped_dek, dek_nonce=sealed.dek_nonce,
                   key_version=sealed.key_version)
    db.add(doc)
    return doc


def read_document(doc: Document) -> bytes:
    ciphertext = _path(doc.file_id).read_bytes()
    sealed = security.Sealed(ciphertext, doc.nonce, doc.wrapped_dek, doc.dek_nonce, doc.key_version)
    return security.unseal(sealed, _doc_aad(doc.submission_id, doc.kind, doc.file_id))


def delete_document(db: Session, doc: Document) -> None:
    try:
        _path(doc.file_id).unlink(missing_ok=True)
    except OSError:
        pass
    db.delete(doc)


# --------------------------------------------------------------- upload checks
_PDF_ACTIVE = re.compile(rb"/(JavaScript|JS|Launch|OpenAction|EmbeddedFile|RichMedia)\b")


def sniff(content: bytes) -> str | None:
    if content.startswith(b"%PDF-"):
        return "application/pdf"
    if content[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if content[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    return None


def has_active_content(content: bytes, mime: str) -> bool:
    return mime == "application/pdf" and bool(_PDF_ACTIVE.search(content))
