from datetime import timedelta

from app import jobs, mailer
from app.db import SessionLocal
from app.models import Notification
from app.util import utcnow

from .conftest import EDUCATION, PERSONAL, fill, last_code, open_submission, registered_login


def test_full_user_journey(client):
    registered_login(client)
    me = client.get("/api/auth/me").json()
    assert me["user"]["email"] == "alice@example.com" and me["user"]["role"] == "user"

    types = client.get("/api/submissions/types").json()
    by_code = {t["code"]: t for t in types}
    assert by_code["student-visa"]["open"] and not by_code["residence-renewal"]["open"]
    assert client.post("/api/submissions/start", json={
        "type_code": "residence-renewal", "email": "alice@example.com", "password": "Sunrise-Harbor-48!"}).status_code == 409

    sid = open_submission(client)
    assert client.get(f"/api/submissions/{sid}").json()["unlocked"] is True
    fill(client, sid)
    assert client.get(f"/api/submissions/{sid}/stages/personal").json()["data"]["passport_number"] == "AB1234567"

    r = client.post(f"/api/submissions/{sid}/submit")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "submitted" and body["reference"].startswith("IMM-")
    assert any("Submission registered" in m.subject for m in mailer.OUTBOX)

    # locked after submission
    assert client.put(f"/api/submissions/{sid}/stages/personal", json=PERSONAL).status_code == 409

    # follow-up notice is delivered once it is due
    with SessionLocal() as db:
        note = db.query(Notification).one()
        note.due_at = utcnow() - timedelta(minutes=1)
        db.commit()
    assert jobs.dispatch_due() == 1
    assert any("Follow-up" in m.subject for m in mailer.OUTBOX)
    assert jobs.dispatch_due() == 0


def test_submit_requires_everything(client):
    registered_login(client)
    sid = open_submission(client)
    client.put(f"/api/submissions/{sid}/stages/personal", json=PERSONAL)
    r = client.post(f"/api/submissions/{sid}/submit")
    assert r.status_code == 422
    assert "education" in r.json()["detail"]["missing"]
    assert "document:photo" in r.json()["detail"]["missing"]


def test_stepup_is_required_for_each_submission_and_session(client):
    registered_login(client)
    r = client.post("/api/submissions/start", json={"type_code": "student-visa", "email": "alice@example.com",
                                                    "password": "Sunrise-Harbor-48!"})
    sid = r.json()["submission_id"]
    # password OK but code not yet entered -> data endpoints locked
    assert client.get(f"/api/submissions/{sid}/stages/personal").status_code == 403
    assert client.put(f"/api/submissions/{sid}/stages/personal", json=PERSONAL).json()["detail"] == "step_up_required"
    # wrong code
    assert client.post(f"/api/submissions/{sid}/verify", json={
        "challenge_id": r.json()["challenge_id"], "code": "000000"}).status_code == 400
    # step-up needs the correct password again
    assert client.post("/api/submissions/start", json={"type_code": "work-permit", "email": "alice@example.com",
                                                       "password": "wrong-password-1A!"}).status_code == 403


def test_validation_rejects_bad_data(client):
    registered_login(client)
    sid = open_submission(client)
    bad = dict(PERSONAL, passport_expiry="2020-01-01", date_of_birth="2015-01-01", phone="abc")
    r = client.put(f"/api/submissions/{sid}/stages/personal", json=bad)
    assert r.status_code == 422
    fields = {f["field"] for f in r.json()["detail"]["fields"]}
    assert {"passport_expiry", "date_of_birth", "phone"} <= fields
    assert "2020-01-01" not in r.text  # submitted values are never echoed
    assert client.put(f"/api/submissions/{sid}/stages/personal", json=dict(PERSONAL, extra="x")).status_code == 422
    assert client.put(f"/api/submissions/{sid}/stages/education",
                      json=dict(EDUCATION, start_year=2022, end_year=2019)).status_code == 422
