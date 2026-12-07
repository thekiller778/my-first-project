"""Request models. Everything is strict: unknown fields are rejected, sizes are bounded."""
from __future__ import annotations

import unicodedata
from datetime import date
from typing import Annotated, Literal

from pydantic import (AfterValidator, BaseModel, BeforeValidator, ConfigDict, EmailStr,
                      StringConstraints, field_validator, model_validator)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


def _name(value: str) -> str:
    value = " ".join(value.split())
    if not 2 <= len(value) <= 80:
        raise ValueError("must be 2 to 80 characters")
    if not all(ch.isalpha() or ch in " '.-" for ch in value):
        raise ValueError("letters, spaces, apostrophes, dots and hyphens only")
    return value


def _text(min_len: int, max_len: int, multiline: bool = False):
    def check(value: str) -> str:
        value = value.replace("\r\n", "\n").strip()
        if not min_len <= len(value) <= max_len:
            raise ValueError(f"must be {min_len} to {max_len} characters" if min_len else f"at most {max_len} characters")
        if "<" in value or ">" in value:
            raise ValueError("angle brackets are not allowed")
        for ch in value:
            if unicodedata.category(ch)[0] == "C" and not (multiline and ch == "\n"):
                raise ValueError("control characters are not allowed")
        return value

    return AfterValidator(check)


Name = Annotated[str, AfterValidator(_name)]
Code = Annotated[str, StringConstraints(pattern=r"^\d{6}$")]
ChallengeId = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]
Password = Annotated[str, StringConstraints(min_length=1, max_length=128)]
Passphrase = Annotated[str, StringConstraints(min_length=12, max_length=128)]


def _email(value: str) -> str:
    value = value.strip().lower()
    if len(value) > 254:
        raise ValueError("too long")
    return value


Email = Annotated[EmailStr, AfterValidator(_email)]


# ------------------------------------------------------------------- auth
class RegisterStartIn(Strict):
    email: Email
    full_name: Name


class RegisterCompleteIn(Strict):
    email: Email
    code: Code
    password: Password


class LoginIn(Strict):
    email: Email
    password: Password


class LoginVerifyIn(Strict):
    challenge_id: ChallengeId
    code: Code


class StepUpIn(Strict):
    email: Email
    password: Password


class ProfileIn(Strict):
    full_name: Name


class PasswordChangeIn(Strict):
    current_password: Password
    new_password: Password


class MarkReadIn(Strict):
    ids: list[int] | None = None


# ---------------------------------------------------------- submission data
class PersonalIn(Strict):
    given_name: Name
    family_name: Name
    date_of_birth: date
    nationality: Name
    passport_number: Annotated[
        str,
        BeforeValidator(lambda v: v.strip().upper() if isinstance(v, str) else v),
        StringConstraints(pattern=r"^[A-Z0-9]{6,12}$"),
    ]
    passport_expiry: date
    phone: Annotated[str, StringConstraints(pattern=r"^\+?[0-9 ()\-]{7,20}$")]
    address_line: Annotated[str, _text(5, 200)]
    city: Name
    country: Name
    postal_code: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9 \-]{2,12}$")] | None = None

    @field_validator("date_of_birth")
    @classmethod
    def _age(cls, v: date) -> date:
        today = date.today()
        years = today.year - v.year - ((today.month, today.day) < (v.month, v.day))
        if not 16 <= years <= 100:
            raise ValueError("applicant must be between 16 and 100 years old")
        return v

    @field_validator("passport_expiry")
    @classmethod
    def _expiry(cls, v: date) -> date:
        if v <= date.today():
            raise ValueError("passport has expired")
        return v


class EducationIn(Strict):
    highest_level: Literal["secondary", "vocational", "bachelor", "master", "doctorate"]
    institution: Annotated[str, _text(2, 120)]
    field_of_study: Annotated[str, _text(2, 80)]
    start_year: int
    end_year: int
    graduated: bool
    statement: Annotated[str, _text(0, 1000, multiline=True)] = ""

    @model_validator(mode="after")
    def _years(self) -> "EducationIn":
        this_year = date.today().year
        if not 1970 <= self.start_year <= this_year + 1:
            raise ValueError("start_year is out of range")
        if not self.start_year <= self.end_year <= this_year + 8:
            raise ValueError("end_year must be between start_year and eight years from now")
        return self


class ExportIn(Strict):
    passphrase: Passphrase


class ReasonIn(Strict):
    reason: Annotated[str, _text(10, 300)]


StageName = Literal["personal", "education"]
STAGE_MODELS: dict[str, type[BaseModel]] = {"personal": PersonalIn, "education": EducationIn}
DocKind = Literal["passport_scan", "diploma", "photo", "proof_of_funds"]


class StartIn(Strict):
    type_code: Annotated[str, StringConstraints(pattern=r"^[a-z0-9-]{3,40}$")]
    email: Email
    password: Password


class StepUpVerifyIn(Strict):
    challenge_id: ChallengeId
    code: Code


class AdminUserPatch(Strict):
    role: Literal["user", "reviewer", "admin"] | None = None
    is_active: bool | None = None
