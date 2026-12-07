from __future__ import annotations

import os
from datetime import date, datetime, timezone

from sqlalchemy import DateTime, create_engine, event, select
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from sqlalchemy.types import TypeDecorator

from .config import get_settings

settings = get_settings()


class UTCDateTime(TypeDecorator):
    """Stores UTC, always returns timezone-aware datetimes, refuses naive ones."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetime not allowed")
        return value.astimezone(timezone.utc).replace(tzinfo=None)

    def process_result_value(self, value, dialect):
        return None if value is None else value.replace(tzinfo=timezone.utc)


class Base(DeclarativeBase):
    type_annotation_map = {datetime: UTCDateTime}


settings.data_dir.mkdir(parents=True, exist_ok=True)
os.chmod(settings.data_dir, 0o700)
settings.vault_dir.mkdir(parents=True, exist_ok=True)
os.chmod(settings.vault_dir, 0o700)

engine = create_engine(
    f"sqlite:///{settings.db_path}",
    connect_args={"check_same_thread": False, "timeout": 15},
    pool_pre_ping=True,
)


@event.listens_for(engine, "connect")
def _sqlite_pragmas(dbapi_conn, _record):  # pragma: no cover - trivial
    cur = dbapi_conn.cursor()
    cur.execute("PRAGMA journal_mode=WAL")
    cur.execute("PRAGMA foreign_keys=ON")
    cur.execute("PRAGMA synchronous=NORMAL")
    cur.execute("PRAGMA secure_delete=ON")
    cur.close()


SessionLocal = sessionmaker(bind=engine, expire_on_commit=False, autoflush=True)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


SEED_TYPES = [
    ("student-visa", "Student Visa (Long Stay)",
     "Enrolment at an accredited institution for a programme longer than 90 days.", True, None),
    ("work-permit", "Work Permit",
     "Employment authorisation sponsored by a registered employer.", True, None),
    ("family-reunification", "Family Reunification",
     "Join a spouse, child or parent who is a legal resident.", True, None),
    ("residence-renewal", "Residence Permit Renewal",
     "Renewal window is closed for this cycle.", False, date(2026, 6, 30)),
]


def init_db() -> None:
    from . import models  # noqa: F401  (register tables)

    Base.metadata.create_all(engine)
    for suffix in ("", "-wal", "-shm"):
        path = f"{settings.db_path}{suffix}"
        if os.path.exists(path):
            os.chmod(path, 0o600)
    with SessionLocal() as db:
        if db.scalar(select(models.SubmissionType.id).limit(1)) is None:
            for code, title, desc, is_open, deadline in SEED_TYPES:
                db.add(models.SubmissionType(code=code, title=title, description=desc,
                                             is_open=is_open, deadline=deadline))
            db.commit()
