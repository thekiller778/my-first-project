"""Cryptographic building blocks.

* Passwords: HMAC "pepper" (derived from APP_SECRET) -> Argon2id.
* OTP codes / refresh tokens: stored only as keyed digests.
* Access tokens: HS256 JWT with strict claim and algorithm checks.
* Data at rest: envelope encryption. A fresh AES-256-GCM key (DEK) per record,
  wrapped by a key-encryption key (KEK) derived from DATA_KEY. The record's
  identity is bound in as AAD, so ciphertext cannot be swapped between records.
* Exports: passphrase-protected (scrypt -> AES-256-GCM).
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import lru_cache

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .config import get_settings

ISSUER = "immigration-portal"
AUDIENCE = "immigration-portal-web"
KEY_VERSION = 1


class DecryptionError(Exception):
    pass


def _derive(secret: str, label: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"immigration-portal/v1",
                info=label.encode()).derive(secret.encode())


@lru_cache
def _keys() -> dict[str, bytes]:
    s = get_settings()
    return {
        "jwt": _derive(s.app_secret, "jwt"),
        "otp": _derive(s.app_secret, "otp"),
        "audit": _derive(s.app_secret, "audit"),
        "pepper": _derive(s.app_secret, "password-pepper"),
        "token": _derive(s.app_secret, "token-digest"),
        "kek": _derive(s.data_key, "kek-v1"),
    }


def audit_key() -> bytes:
    return _keys()["audit"]


# ---------------------------------------------------------------- passwords
_ph = PasswordHasher()  # Argon2id with the library's recommended parameters


def _prehash(password: str) -> str:
    return hmac.new(_keys()["pepper"], password.encode(), hashlib.sha256).hexdigest()


def hash_password(password: str) -> str:
    return _ph.hash(_prehash(password))


def verify_password(stored: str | None, password: str) -> bool:
    if not stored:
        return False
    try:
        return _ph.verify(stored, _prehash(password))
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def password_needs_rehash(stored: str) -> bool:
    return _ph.check_needs_rehash(stored)


@lru_cache
def _dummy_hash() -> str:
    return _ph.hash("not-a-real-password")


def burn_password_check(password: str) -> None:
    """Spend the same time as a real verification (hides which e-mails exist)."""
    verify_password(_dummy_hash(), password)


_COMMON = (
    "password", "passw0rd", "qwerty", "azerty", "123456", "111111", "letmein", "welcome",
    "admin", "iloveyou", "monkey", "dragon", "abc123", "algeria", "dz1962", "motdepasse",
)


def password_problems(password: str, *, email: str = "", name: str = "") -> list[str]:
    problems: list[str] = []
    if len(password) < 12:
        problems.append("Use at least 12 characters.")
    if len(password) > 128:
        problems.append("Use at most 128 characters.")
    classes = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if classes < 3:
        problems.append("Mix at least three of: lowercase, uppercase, digits, symbols.")
    low = password.lower()
    if any(word in low for word in _COMMON):
        problems.append("Avoid common words and patterns.")
    local = email.split("@")[0].lower()
    if len(local) >= 4 and local in low:
        problems.append("Do not include your e-mail name.")
    if any(len(part) >= 4 and part.lower() in low for part in name.split()):
        problems.append("Do not include your name.")
    if re.search(r"(.)\1{3,}", password):
        problems.append("Avoid long runs of the same character.")
    return problems


# --------------------------------------------------- one-time codes / tokens
def new_otp() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def otp_digest(challenge_id: str, code: str) -> str:
    return hmac.new(_keys()["otp"], f"{challenge_id}:{code}".encode(), hashlib.sha256).hexdigest()


def digests_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a, b)


def new_opaque_token() -> str:
    return secrets.token_urlsafe(48)


def token_digest(token: str) -> str:
    return hmac.new(_keys()["token"], token.encode(), hashlib.sha256).hexdigest()


# --------------------------------------------------------------------- JWT
def issue_access_token(*, user_id: str, session_id: str, csrf: str, ttl_seconds: int) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "iss": ISSUER, "aud": AUDIENCE, "sub": user_id, "sid": session_id, "csrf": csrf,
        "jti": secrets.token_hex(8), "iat": now, "exp": now + timedelta(seconds=ttl_seconds),
    }
    return jwt.encode(payload, _keys()["jwt"], algorithm="HS256")


def decode_access_token(token: str) -> dict:
    return jwt.decode(
        token, _keys()["jwt"], algorithms=["HS256"], audience=AUDIENCE, issuer=ISSUER,
        options={"require": ["exp", "iat", "iss", "aud", "sub", "sid", "csrf"]},
    )


# ------------------------------------------------------ envelope encryption
@dataclass(frozen=True)
class Sealed:
    ciphertext: bytes
    nonce: bytes
    wrapped_dek: bytes
    dek_nonce: bytes
    key_version: int = KEY_VERSION


def seal(plaintext: bytes, aad: bytes) -> Sealed:
    dek = AESGCM.generate_key(bit_length=256)
    nonce, dek_nonce = os.urandom(12), os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, aad)
    wrapped = AESGCM(_keys()["kek"]).encrypt(dek_nonce, dek, aad)
    return Sealed(ciphertext, nonce, wrapped, dek_nonce)


def unseal(sealed: Sealed, aad: bytes) -> bytes:
    try:
        dek = AESGCM(_keys()["kek"]).decrypt(sealed.dek_nonce, sealed.wrapped_dek, aad)
        return AESGCM(dek).decrypt(sealed.nonce, sealed.ciphertext, aad)
    except InvalidTag as exc:
        raise DecryptionError("authentication failed") from exc


# -------------------------------------------- passphrase-protected exports
EXPORT_MAGIC = b"IMMENC1\n"
_SCRYPT_N = 2**15


def export_protect(plaintext: bytes, passphrase: str) -> bytes:
    salt, nonce = os.urandom(16), os.urandom(12)
    key = Scrypt(salt=salt, length=32, n=_SCRYPT_N, r=8, p=1).derive(passphrase.encode())
    return EXPORT_MAGIC + salt + nonce + AESGCM(key).encrypt(nonce, plaintext, EXPORT_MAGIC)


def export_open(blob: bytes, passphrase: str) -> bytes:
    if not blob.startswith(EXPORT_MAGIC) or len(blob) < len(EXPORT_MAGIC) + 28:
        raise DecryptionError("not an export file")
    body = blob[len(EXPORT_MAGIC):]
    salt, nonce, ciphertext = body[:16], body[16:28], body[28:]
    key = Scrypt(salt=salt, length=32, n=_SCRYPT_N, r=8, p=1).derive(passphrase.encode())
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, EXPORT_MAGIC)
    except InvalidTag as exc:
        raise DecryptionError("wrong passphrase or damaged file") from exc


def decode_access_token_allow_expired(token: str) -> dict | None:
    """Signature/issuer/audience still checked; only expiry is ignored (used by logout)."""
    try:
        return jwt.decode(token, _keys()["jwt"], algorithms=["HS256"], audience=AUDIENCE, issuer=ISSUER,
                          options={"verify_exp": False, "require": ["sid"]})
    except jwt.PyJWTError:
        return None
