
import io
import os
import re
import tempfile
from pathlib import Path

import pikepdf

_tmp = tempfile.mkdtemp(prefix="portal-test-")
os.environ.update({
    "ENV": "development",
    "MAIL_BACKEND": "memory",
    "DATA_DIR": _tmp,
    "APP_SECRET": "t" * 48,
    "DATA_KEY": "k" * 48,
    "ALLOWED_HOSTS": "testserver,localhost",
    "COOKIE_SECURE": "false",
    "ENABLE_DOCS": "false",
})

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import mailer, security  # noqa: E402
from app.db import Base, SessionLocal, engine, init_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models import User  # noqa: E402
from app.ratelimit import limiter  # noqa: E402

UA = "Mozilla/5.0 (TestBrowser/1.0)"
PASSWORD = "Sunrise-Harbor-48!"


@pytest.fixture(autouse=True)
def fresh():
    Base.metadata.drop_all(engine)
    init_db()
    limiter.reset()
    mailer.OUTBOX.clear()

    from app.config import get_settings

    for leftover in get_settings().vault_dir.iterdir():
        leftover.unlink()

    yield


def new_client(ua: str = UA) -> TestClient:
    return TestClient(
        app,
        base_url="http://testserver",
        headers={"user-agent": ua},
        raise_server_exceptions=False,
    )


@pytest.fixture
def client():
    with new_client() as c:
        yield c


def last_code(to: str, subject_contains: str = "") -> str:
    for msg in reversed(mailer.OUTBOX):
        if msg.to == to and subject_contains in msg.subject:
            m = re.search(r"\b(\d{6})\b", msg.text)
            if m:
                return m.group(1)

    raise AssertionError(f"no code mail for {to} ({subject_contains})")


def register(
    c: TestClient,
    email="alice@example.com",
    name="Alice Martin",
    password=PASSWORD,
):
    assert c.post(
        "/api/auth/register/start",
        json={"email": email, "full_name": name},
    ).status_code == 202

    code = last_code(email, "verification")

    r = c.post(
        "/api/auth/register/complete",
        json={
            "email": email,
            "code": code,
            "password": password,
        },
    )

    assert r.status_code == 200, r.text


def login(
    c: TestClient,
    email="alice@example.com",
    password=PASSWORD,
):
    r = c.post(
        "/api/auth/login",
        json={"email": email, "password": password},
    )

    assert r.status_code == 200, r.text

    cid = r.json()["challenge_id"]

    r = c.post(
        "/api/auth/login/verify",
        json={
            "challenge_id": cid,
            "code": last_code(email, "sign-in"),
        },
    )

    assert r.status_code == 200, r.text

    c.headers["x-csrf-token"] = r.json()["csrf"]

    return r.json()


def make_user(
    role: str,
    email: str,
    name: str = "Staff Member",
    password: str = PASSWORD,
) -> str:
    with SessionLocal() as db:
        u = User(
            email=email,
            full_name=name,
            role=role,
            email_verified=True,
            password_hash=security.hash_password(password),
        )

        db.add(u)
        db.commit()

        return u.id


def registered_login(
    c: TestClient,
    email="alice@example.com",
    name="Alice Martin",
):
    register(c, email, name)
    return login(c, email)


def open_submission(
    c: TestClient,
    type_code="student-visa",
    email="alice@example.com",
    password=PASSWORD,
) -> str:
    r = c.post(
        "/api/submissions/start",
        json={
            "type_code": type_code,
            "email": email,
            "password": password,
        },
    )

    assert r.status_code == 200, r.text

    sid = r.json()["submission_id"]
    cid = r.json()["challenge_id"]

    r = c.post(
        f"/api/submissions/{sid}/verify",
        json={
            "challenge_id": cid,
            "code": last_code(email, "access code"),
        },
    )

    assert r.status_code == 200, r.text

    return sid


PERSONAL = {
    "given_name": "Alice",
    "family_name": "Martin",
    "date_of_birth": "1999-04-12",
    "nationality": "Algerian",
    "passport_number": "ab1234567",
    "passport_expiry": "2032-01-01",
    "phone": "+213 555 12 34 56",
    "address_line": "12 Rue Didouche Mourad",
    "city": "Algiers",
    "country": "Algeria",
    "postal_code": "16000",
}

EDUCATION = {
    "highest_level": "bachelor",
    "institution": "University of Science and Technology Houari Boumediene",
    "field_of_study": "Computer Science",
    "start_year": 2017,
    "end_year": 2021,
    "graduated": True,
    "statement": "I want to continue my studies in cybersecurity.",
}


def create_test_pdf():
    with pikepdf.Pdf.new() as pdf:
        pdf.add_blank_page()

        output = io.BytesIO()
        pdf.save(output)

        return output.getvalue()


PDF = create_test_pdf()

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64


def fill(
    c: TestClient,
    sid: str,
    personal=None,
    education=None,
    docs=True,
):
    r = c.put(
        f"/api/submissions/{sid}/stages/personal",
        json=personal or PERSONAL,
    )

    assert r.status_code == 200, r.text

    r = c.put(
        f"/api/submissions/{sid}/stages/education",
        json=education or EDUCATION,
    )

    assert r.status_code == 200, r.text

    if docs:
        documents = {
            "passport_scan": (PDF, "application/pdf"),
            "diploma": (PDF, "application/pdf"),
            "photo": (PNG, "image/png"),
        }

        for kind, (content, mime) in documents.items():
            r = c.post(
                f"/api/submissions/{sid}/documents/{kind}",
                files={
                    "file": ("x.bin", content, mime),
                },
            )

            assert r.status_code == 200, r.text
