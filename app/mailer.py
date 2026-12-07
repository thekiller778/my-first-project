"""Outgoing e-mail. Backends: smtp (e.g. Mailpit or a real relay), file (dev), memory (tests)."""
from __future__ import annotations

import logging
import os
import secrets
import smtplib
from dataclasses import dataclass
from email.message import EmailMessage

from .config import get_settings
from .util import utcnow

log = logging.getLogger("immigration.mail")


@dataclass
class Message:
    to: str
    subject: str
    text: str
    html: str | None = None


OUTBOX: list[Message] = []  # memory backend only


def _build(msg: Message) -> EmailMessage:
    s = get_settings()
    out = EmailMessage()
    out["From"] = s.mail_from
    out["To"] = msg.to
    out["Subject"] = msg.subject
    out.set_content(msg.text)
    if msg.html:
        out.add_alternative(msg.html, subtype="html")
    return out


def send(msg: Message) -> None:
    s = get_settings()
    try:
        if s.mail_backend == "memory":
            OUTBOX.append(msg)
        elif s.mail_backend == "file":
            s.outbox_dir.mkdir(parents=True, exist_ok=True)
            name = f"{utcnow().strftime('%Y%m%dT%H%M%S')}-{secrets.token_hex(3)}.eml"
            fd = os.open(s.outbox_dir / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(bytes(_build(msg)))
        else:
            with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=10) as smtp:
                if s.smtp_starttls:
                    smtp.starttls()
                if s.smtp_user:
                    smtp.login(s.smtp_user, s.smtp_password)
                smtp.send_message(_build(msg))
    except Exception:  # never let a mail problem break a request; never log the body
        log.exception("could not deliver e-mail (subject=%r)", msg.subject)
