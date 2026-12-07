"""E-mail templates. Bodies never contain personal data beyond a first name and a reference."""
from __future__ import annotations

from datetime import datetime
from html import escape

from .config import get_settings
from .mailer import Message


def _wrap(title: str, lines: list[str], code: str | None = None) -> tuple[str, str]:
    text = "\n\n".join(lines)
    if code:
        text = f"{lines[0]}\n\n    {code}\n\n" + "\n\n".join(lines[1:])
    body = "".join(f"<p>{escape(line)}</p>" for line in lines[:1])
    if code:
        body += (f'<p style="font-size:28px;letter-spacing:6px;font-weight:700;'
                 f'font-family:monospace">{escape(code)}</p>')
    body += "".join(f"<p>{escape(line)}</p>" for line in lines[1:])
    html = f"<div style=\"font-family:system-ui,sans-serif;max-width:480px\"><h2>{escape(title)}</h2>{body}</div>"
    return text, html


def _first(name: str) -> str:
    return name.split()[0] if name.split() else "there"


def _code_mail(to: str, name: str, subject: str, intro: str, code: str, minutes: int) -> Message:
    lines = [
        f"Hello {_first(name)}, {intro}",
        f"This code expires in {minutes} minutes and can be used once.",
        "Never share it with anyone. Our staff will never ask for it. "
        "If you did not request it, ignore this message and consider changing your password.",
    ]
    text, html = _wrap(subject, lines, code)
    return Message(to, subject, text, html)


def verification_code(to: str, name: str, code: str, minutes: int) -> Message:
    return _code_mail(to, name, "Your verification code", "use this code to finish creating your account:", code, minutes)


def login_code(to: str, name: str, code: str, minutes: int) -> Message:
    return _code_mail(to, name, "Your sign-in code", "use this code to finish signing in:", code, minutes)


def stepup_code(to: str, name: str, code: str, minutes: int, title: str) -> Message:
    return _code_mail(to, name, "Your submission access code",
                      f'use this code to open your "{title}" submission:', code, minutes)


def account_exists(to: str) -> Message:
    text, html = _wrap("Account already exists", [
        "Someone tried to register this e-mail address, but an account already exists.",
        "If it was you, simply sign in. If you forgot your password, contact support. "
        "If it was not you, no action is needed.",
    ])
    return Message(to, "Registration attempt on your account", text, html)


def new_device(to: str, name: str, ip: str, when: datetime) -> Message:
    text, html = _wrap("New sign-in", [
        f"Hello {_first(name)}, we noticed a sign-in from a device we have not seen before.",
        f"Time: {when:%Y-%m-%d %H:%M} UTC. Source address: {ip}.",
        "If this was you, nothing to do. If not, sign in and change your password, "
        "then review the Alerts and Sessions pages.",
    ])
    return Message(to, "New device signed in to your account", text, html)


def account_locked(to: str, name: str, minutes: int) -> Message:
    text, html = _wrap("Account temporarily locked", [
        f"Hello {_first(name)}, after several failed sign-in attempts your account is locked for {minutes} minutes.",
        "If this was not you, change your password once you can sign in again.",
    ])
    return Message(to, "Your account was temporarily locked", text, html)


def password_changed(to: str, name: str) -> Message:
    text, html = _wrap("Password changed", [
        f"Hello {_first(name)}, your password was just changed and all other sessions were signed out.",
        "If you did not do this, contact support immediately.",
    ])
    return Message(to, "Your password was changed", text, html)


def submission_registered(to: str, name: str, title: str, reference: str, follow_up: datetime) -> Message:
    text, html = _wrap("Submission registered", [
        f"Hello {_first(name)}, your \"{title}\" submission has been registered.",
        f"Reference number: {reference}. Keep it for all correspondence.",
        f"A follow-up notice will be sent to this address on or around {follow_up:%d %B %Y}. "
        "No action is needed from you in the meantime.",
        "You can review your submission at any time from your dashboard.",
    ])
    return Message(to, f"Submission registered: {reference}", text, html)


def follow_up(to: str, name: str, title: str, reference: str) -> Message:
    url = get_settings().public_url
    text, html = _wrap("Follow-up on your submission", [
        f"Hello {_first(name)}, this is a follow-up on your \"{title}\" submission ({reference}).",
        "It remains in review. You do not need to do anything right now. "
        f"Sign in at {url} to check for updates.",
    ])
    return Message(to, f"Follow-up on your submission {reference}", text, html)


def reviewer_access(to: str, name: str, reference: str) -> Message:
    text, html = _wrap("Your submission was opened by staff", [
        f"Hello {_first(name)}, a case officer opened your submission {reference} for review.",
        "You can see who, when and why under Alerts in your account.",
    ])
    return Message(to, f"Staff accessed your submission {reference}", text, html)
