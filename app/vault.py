
"""Encrypted storage for stage data (in the DB) and documents (files in the vault)."""
from __future__ import annotations

import io
import json
import os
import re

import pikepdf
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import security
from .config import get_settings
from .models import Document, StageData, Submission
from .util import new_id, utcnow


class PdfSanitizationError(ValueError):
    """Raised when a PDF cannot be safely opened or sanitized."""


def _stage_aad(submission_id: str, stage: str) -> bytes:
    return f"stage:{submission_id}:{stage}".encode()


def _doc_aad(submission_id: str, kind: str, file_id: str) -> bytes:
    return f"doc:{submission_id}:{kind}:{file_id}".encode()


def save_stage(db: Session, submission_id: str, stage: str, data: dict) -> None:
    sealed = security.seal(
        json.dumps(data, separators=(",", ":")).encode(),
        _stage_aad(submission_id, stage),
    )
    row = db.scalar(
        select(StageData).where(
            StageData.submission_id == submission_id,
            StageData.stage == stage,
        )
    )
    if row is None:
        row = StageData(submission_id=submission_id, stage=stage)
        db.add(row)

    row.ciphertext = sealed.ciphertext
    row.nonce = sealed.nonce
    row.wrapped_dek = sealed.wrapped_dek
    row.dek_nonce = sealed.dek_nonce
    row.key_version = sealed.key_version
    row.updated_at = utcnow()


def load_stage(db: Session, submission_id: str, stage: str) -> dict | None:
    row = db.scalar(
        select(StageData).where(
            StageData.submission_id == submission_id,
            StageData.stage == stage,
        )
    )
    if row is None:
        return None

    sealed = security.Sealed(
        row.ciphertext,
        row.nonce,
        row.wrapped_dek,
        row.dek_nonce,
        row.key_version,
    )
    return json.loads(
        security.unseal(sealed, _stage_aad(submission_id, stage))
    )


def stage_exists(db: Session, submission_id: str, stage: str) -> bool:
    return db.scalar(
        select(StageData.id).where(
            StageData.submission_id == submission_id,
            StageData.stage == stage,
        )
    ) is not None


def _path(file_id: str):
    if not re.fullmatch(r"[0-9a-f]{32}", file_id):
        raise ValueError("bad file id")
    return get_settings().vault_dir / file_id


# PDF entries that can execute actions, embed files, or add interactive content.
_UNSAFE_PDF_KEYS = {
    "/A",
    "/AA",
    "/OpenAction",
    "/JS",
    "/JavaScript",
    "/Launch",
    "/EmbeddedFiles",
    "/EmbeddedFile",
    "/RichMedia",
    "/XFA",
    "/AcroForm",
    "/Movie",
    "/Sound",
    "/SubmitForm",
    "/ImportData",
    "/GoToR",
    "/GoToE",
    "/Rendition",
    "/3D",
    "/Filespec",
    "/Annots",
    "/Names",
}


def _remove_unsafe_entries(obj, visited: set, depth: int = 0) -> None:
    """Recursively remove dangerous entries from PDF dictionaries and arrays."""
    if depth > 100:
        raise PdfSanitizationError("PDF object nesting is too deep.")

    try:
        objgen = obj.objgen
        if objgen != (0, 0):
            if objgen in visited:
                return
            visited.add(objgen)
    except (AttributeError, TypeError):
        pass

    if isinstance(obj, pikepdf.Dictionary):
        for key in list(obj.keys()):
            key_name = str(key)

            if key_name in _UNSAFE_PDF_KEYS:
                del obj[key]
                continue

            _remove_unsafe_entries(obj[key], visited, depth + 1)

    elif isinstance(obj, pikepdf.Array):
        for item in obj:
            _remove_unsafe_entries(item, visited, depth + 1)


def sanitize_pdf(content: bytes) -> bytes:
    """Rebuild a PDF after removing active and interactive content."""
    try:
        with pikepdf.Pdf.open(
            io.BytesIO(content),
            attempt_recovery=False,
        ) as pdf:
            if len(pdf.pages) == 0:
                raise PdfSanitizationError("PDF has no pages.")

            _remove_unsafe_entries(pdf.Root, set())

            output = io.BytesIO()
            pdf.save(output)
            cleaned = output.getvalue()

            if not cleaned.startswith(b"%PDF-"):
                raise PdfSanitizationError("Sanitized PDF is invalid.")

            return cleaned

    except PdfSanitizationError:
        raise
    except Exception as exc:
        raise PdfSanitizationError(
            "PDF is malformed, encrypted, or cannot be sanitized."
        ) from exc


def save_document(
    db: Session,
    submission: Submission,
    kind: str,
    mime: str,
    content: bytes,
) -> Document:
    # Sanitize before deleting an existing document or encrypting the new one.
    # JPEG and PNG files are preserved unchanged.
    if mime == "application/pdf":
        content = sanitize_pdf(content)

    old = db.scalar(
        select(Document).where(
            Document.submission_id == submission.id,
            Document.kind == kind,
        )
    )
    if old is not None:
        delete_document(db, old)
        db.flush()

    file_id = new_id()
    sealed = security.seal(
        content,
        _doc_aad(submission.id, kind, file_id),
    )

    fd = os.open(
        _path(file_id),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )
    with os.fdopen(fd, "wb") as fh:
        fh.write(sealed.ciphertext)

    doc = Document(
        submission_id=submission.id,
        kind=kind,
        file_id=file_id,
        mime=mime,
        size=len(content),
        nonce=sealed.nonce,
        wrapped_dek=sealed.wrapped_dek,
        dek_nonce=sealed.dek_nonce,
        key_version=sealed.key_version,
    )
    db.add(doc)
    return doc


def read_document(doc: Document) -> bytes:
    ciphertext = _path(doc.file_id).read_bytes()
    sealed = security.Sealed(
        ciphertext,
        doc.nonce,
        doc.wrapped_dek,
        doc.dek_nonce,
        doc.key_version,
    )
    return security.unseal(
        sealed,
        _doc_aad(doc.submission_id, doc.kind, doc.file_id),
    )


def delete_document(db: Session, doc: Document) -> None:
    try:
        _path(doc.file_id).unlink(missing_ok=True)
    except OSError:
        pass
    db.delete(doc)


# --------------------------------------------------------------- upload checks

def sniff(content: bytes) -> str | None:
    if content.startswith(b"%PDF-"):
        return "application/pdf"
    if content[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if content[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    return None


def has_active_content(content: bytes, mime: str) -> bool:
    """Compatibility helper; PDF sanitization is performed by save_document."""
    if mime != "application/pdf":
        return False

    try:
        with pikepdf.Pdf.open(io.BytesIO(content), attempt_recovery=False) as pdf:
            root = pdf.Root
            return any(
                key in root
                for key in ("/OpenAction", "/AA", "/AcroForm", "/Names")
            )
    except Exception:
        return True
