# Immigration Submission Portal

A secure web platform for immigration submissions, built as a data-security case study.
**FastAPI + SQLite + SQLAlchemy, vanilla HTML/CSS/JS.** This is the *secured* build; the testing kit comes next.

## What users can do
1. **Register** (e-mail verification code) and **sign in** with password **+ e-mailed one-time code**.
2. See the **dashboard** (open submissions), **account settings**, active **sessions**, and **security alerts** (each with source IP and device).
3. Open a submission: password **and a new e-mailed code** again (step-up), then fill 3 stages: **personal → education → documents**.
4. Submit: confirmation e-mail with a reference number, and a **follow-up notice** sent later (default 14 days).

Roles: `user`, `reviewer` (triage queue, justified time-boxed case access), `admin` (accounts, monitoring, audit trail; cannot read case data).

## Quick start (development)

```bash
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# development mode: temporary secrets, e-mails are written to data/outbox/*.eml
ENV=development MAIL_BACKEND=file COOKIE_SECURE=false \
  python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-server-header
# open http://localhost:8000
```
Windows PowerShell: set variables first (`$env:ENV="development"; $env:MAIL_BACKEND="file"; $env:COOKIE_SECURE="false"`), then run uvicorn.
Read the sign-in codes in `data/outbox/` (open the newest `.eml` in a text editor), or use **Mailpit** (`MAIL_BACKEND=smtp`, port 1025, UI on 8025) to see mails live while streaming.

Create staff accounts: `python manage.py create-user admin you@example.com` (or `reviewer`).

## Production-style run (TLS, as in the lab)

```bash
python manage.py init                      # writes .env with fresh secrets (keep DATA_KEY safe!)
# edit .env: ALLOWED_HOSTS, PUBLIC_URL, mail settings
mkcert -install && mkdir certs && mkcert -cert-file certs/portal.pem -key-file certs/portal-key.pem localhost portal.lan
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-server-header   # app listens on loopback only
caddy run --config proxy/Caddyfile         # TLS 1.2/1.3 on :443, HTTP -> HTTPS redirect, body-size cap
```
For phones on the hotspot: install the mkcert root CA on the phone, add the laptop's hotspot IP to `ALLOWED_HOSTS` and the Caddy site list.
The app **refuses to start in production** with missing/short secrets, `COOKIE_SECURE=false`, or `ALLOWED_HOSTS=*`.

Firewall (Linux example): `ufw default deny incoming; ufw allow 443/tcp; ufw allow 80/tcp` — port 8000 is never exposed.

## Tests
```bash
pip install -r requirements-dev.txt && python -m pytest -q      # 60 tests, ~20 s
```
They cover the full journey **and** the attacks: SQL injection payloads, XSS, forged/tampered/`alg:none` JWTs, CSRF, session hijack replay, refresh-token reuse, IDOR, brute force/lockout/OTP guessing, rate limiting, malicious uploads, ciphertext swapping, prompt-injection payloads (incl. obfuscated, multilingual, base64), audit-log tampering, and security headers.

## Security design → course concepts

| Threat | Control (where) |
|---|---|
| Stolen/guessed passwords | Argon2id + HMAC pepper, 12+ char policy, generic errors, lockout after 5 failures, **e-mail OTP second factor** (`security.py`, `authflow.py`, `otp.py`) |
| OTP guessing/replay | 6 digits, 5 min, single use, 5 attempts, purpose- and submission-bound, stored only as keyed digest |
| Token theft (XSS) | JWT in **HttpOnly, SameSite=Strict, `__Host-`/`__Secure-` cookies**; script cannot read it; strict CSP (`script-src 'self'`, no inline) |
| Session hijacking | 15-min access JWT; rotating refresh token with **reuse detection**; session bound to User-Agent (+IP); idle/absolute timeout; server-side revocation; "critical" alert on mismatch (`deps.py`, `routes/auth.py`) |
| CSRF | SameSite=Strict + per-session CSRF token in a custom header; custom header required on refresh/logout |
| SQL injection | SQLAlchemy ORM only (bound parameters), strict Pydantic validation on every input (`schemas.py`) |
| XSS / HTML injection | Input validation rejects markup; UI renders with `textContent` only; CSP; `nosniff` |
| Broken access control / IDOR | Role dependencies (401 / 403), ownership check returns **404** for foreign ids and logs `idor_attempt`; step-up grant per session **and** submission |
| Insider threat | **Envelope encryption** (AES-256-GCM per-record key wrapped by a master key, AAD-bound to the record); documents stored encrypted in a vault, original file names never stored; **downloads are re-encrypted with the owner's passphrase**; reviewers get masked data, justified 15-min access, owner notified; admins cannot read case data; **hash-chained audit log** (`vault.py`, `audit.py`, `routes/staff.py`) |
| Malicious uploads | Size cap, magic-byte sniffing (extension and client MIME ignored), PDFs with scripts/embedded files rejected |
| Brute force / DoS | Sliding-window rate limits (429 + `Retry-After`), per-address e-mail throttle, body size limits |
| Prompt injection against the AI agent | Guardrail scan at save time (normalisation, look-alike/leetspeak/spacing, multilingual rules, base64) → **blocked / flagged**; agent treats text as data, has no tools, and emits only fixed codes (`guardrails.py`, `agent.py`) |
| Network eavesdropping | TLS 1.2/1.3 via Caddy, HSTS, secure cookies, security headers; app bound to loopback |

HTTP status codes: **401** not signed in / session invalid · **403** signed in but not allowed (role, CSRF, step-up, wrong password during step-up) · **404** not found *or not yours* · **422** invalid input · **429** too many requests.

## Known limitations (be honest in the report)
- **Guardrail is heuristic.** It reduces, not eliminates, prompt-injection risk; the real protection is the agent design (no tools, constrained output, human review). If you later connect an LLM, keep that design.
- **Rate limiter is in-memory** (one server process). Use Redis for several workers. SQLite is single-node.
- **Master key (`DATA_KEY`) lives in `.env`.** Production would use a KMS/HSM; rotation is supported by the `key_version` columns but not automated.
- **HS256 JWT** (shared secret) is fine for one service; use asymmetric keys if other services must verify tokens.
- Malware scanning of uploads (ClamAV) and PDF deep-sanitising are not included; compressed PDF objects can hide active content.
- E-mail is the second factor: an attacker who controls the mailbox defeats it. TOTP/WebAuthn would be the next step.
- Bind-to-IP can sign out users who roam between networks; set `SESSION_BIND_IP=false` if that hurts.

## Layout
```
app/            FastAPI app (config, db, models, security, guardrails, agent, routes/)
static/         index.html, styles.css, app.js (no inline scripts or styles: CSP-safe)
proxy/Caddyfile TLS reverse proxy
tools/decrypt_export.py   open a downloaded .immenc document with its passphrase
tests/          pytest suite
manage.py       init / create-user / verify-audit / send-followups
```
Run `python manage.py send-followups` from cron if you prefer not to rely on the built-in 60-second scheduler thread.
