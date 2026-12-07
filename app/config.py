"""Application settings, read from environment variables (and an optional .env file).

Production mode is the default and refuses to start with weak or missing secrets.
"""
from __future__ import annotations

import logging
import os
import secrets
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

log = logging.getLogger("immigration.config")

ROOT = Path(__file__).resolve().parent.parent
MIN_SECRET_CHARS = 40


class ConfigError(RuntimeError):
    pass


def load_dotenv(path: Path) -> None:
    """Tiny .env reader. Variables already present in the real environment win."""
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer") from exc


@dataclass(frozen=True)
class Settings:
    env: str
    app_secret: str
    data_key: str
    data_dir: Path
    allowed_hosts: tuple[str, ...]
    public_url: str
    cookie_secure: bool
    trust_proxy: bool
    bind_ip: bool
    enable_docs: bool
    mail_backend: str
    mail_from: str
    smtp_host: str
    smtp_port: int
    smtp_user: str
    smtp_password: str
    smtp_starttls: bool
    access_ttl_seconds: int
    session_idle_seconds: int
    session_max_seconds: int
    otp_ttl_seconds: int
    stepup_ttl_seconds: int
    followup_delay_seconds: int
    max_upload_bytes: int

    @property
    def production(self) -> bool:
        return self.env == "production"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "app.db"

    @property
    def vault_dir(self) -> Path:
        return self.data_dir / "vault"

    @property
    def outbox_dir(self) -> Path:
        return self.data_dir / "outbox"


@lru_cache
def get_settings() -> Settings:
    load_dotenv(ROOT / ".env")

    env = os.environ.get("ENV", "production").strip().lower()
    if env not in {"production", "development"}:
        raise ConfigError("ENV must be 'production' or 'development'")

    app_secret = os.environ.get("APP_SECRET", "")
    data_key = os.environ.get("DATA_KEY", "")
    if env == "production":
        for name, value in (("APP_SECRET", app_secret), ("DATA_KEY", data_key)):
            if len(value) < MIN_SECRET_CHARS:
                raise ConfigError(
                    f"{name} is missing or shorter than {MIN_SECRET_CHARS} characters. "
                    "Run `python manage.py init` to generate one."
                )
        if app_secret == data_key:
            raise ConfigError("APP_SECRET and DATA_KEY must be different values")
    else:
        if len(app_secret) < MIN_SECRET_CHARS:
            app_secret = secrets.token_urlsafe(48)
            log.warning("APP_SECRET not set: using a temporary one (sessions reset on restart)")
        if len(data_key) < MIN_SECRET_CHARS:
            data_key = secrets.token_urlsafe(48)
            log.warning("DATA_KEY not set: using a temporary one (stored data becomes unreadable on restart)")

    cookie_secure = _bool("COOKIE_SECURE", env == "production")
    if env == "production" and not cookie_secure:
        raise ConfigError("COOKIE_SECURE must be true in production")

    hosts = tuple(h.strip() for h in os.environ.get("ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if h.strip())
    if not hosts:
        raise ConfigError("ALLOWED_HOSTS must not be empty")
    if env == "production" and "*" in hosts:
        raise ConfigError("ALLOWED_HOSTS must not contain '*' in production")

    mail_backend = os.environ.get("MAIL_BACKEND", "file").strip().lower()
    if mail_backend not in {"smtp", "file", "memory"}:
        raise ConfigError("MAIL_BACKEND must be smtp, file or memory")

    data_dir = Path(os.environ.get("DATA_DIR", str(ROOT / "data"))).expanduser().resolve()

    return Settings(
        env=env,
        app_secret=app_secret,
        data_key=data_key,
        data_dir=data_dir,
        allowed_hosts=hosts,
        public_url=os.environ.get("PUBLIC_URL", "http://localhost:8000").rstrip("/"),
        cookie_secure=cookie_secure,
        trust_proxy=_bool("TRUST_PROXY", False),
        bind_ip=_bool("SESSION_BIND_IP", True),
        enable_docs=_bool("ENABLE_DOCS", False),
        mail_backend=mail_backend,
        mail_from=os.environ.get("MAIL_FROM", "Immigration Portal <no-reply@portal.local>"),
        smtp_host=os.environ.get("SMTP_HOST", "localhost"),
        smtp_port=_int("SMTP_PORT", 1025),
        smtp_user=os.environ.get("SMTP_USER", ""),
        smtp_password=os.environ.get("SMTP_PASSWORD", ""),
        smtp_starttls=_bool("SMTP_STARTTLS", False),
        access_ttl_seconds=_int("ACCESS_TTL_SECONDS", 15 * 60),
        session_idle_seconds=_int("SESSION_IDLE_SECONDS", 30 * 60),
        session_max_seconds=_int("SESSION_MAX_SECONDS", 12 * 3600),
        otp_ttl_seconds=_int("OTP_TTL_SECONDS", 5 * 60),
        stepup_ttl_seconds=_int("STEPUP_TTL_SECONDS", 30 * 60),
        followup_delay_seconds=_int("FOLLOWUP_DELAY_SECONDS", 14 * 24 * 3600),
        max_upload_bytes=_int("MAX_UPLOAD_MB", 5) * 1024 * 1024,
    )
