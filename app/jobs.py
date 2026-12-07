"""Background job: send follow-up notices when they fall due."""
from __future__ import annotations

import logging
import threading

from sqlalchemy import select

from . import emails, mailer
from .db import SessionLocal
from .models import Notification, Submission, SubmissionType, User
from .util import utcnow

log = logging.getLogger("immigration.jobs")


def dispatch_due() -> int:
    sent = 0
    with SessionLocal() as db:
        due = db.scalars(select(Notification).where(Notification.sent_at.is_(None),
                                                    Notification.due_at <= utcnow()).limit(100)).all()
        for note in due:
            user, sub = db.get(User, note.user_id), db.get(Submission, note.submission_id)
            if user and sub and user.is_active:
                stype = db.get(SubmissionType, sub.type_id)
                mailer.send(emails.follow_up(user.email, user.full_name, stype.title, sub.reference or ""))
                sent += 1
            note.sent_at = utcnow()
        db.commit()
    return sent


def start_scheduler(stop: threading.Event, interval: int = 60) -> threading.Thread:
    def loop() -> None:
        while not stop.wait(interval):
            try:
                dispatch_due()
            except Exception:
                log.exception("follow-up dispatcher failed")

    thread = threading.Thread(target=loop, name="followups", daemon=True)
    thread.start()
    return thread
