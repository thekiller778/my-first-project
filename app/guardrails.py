"""Prompt-injection guardrail for free text that an AI agent will later read.

Layers (each one is useful on its own; together they are hard to bypass casually):
  1. Normalisation: Unicode NFKC, zero-width/bidi characters removed, case-folded,
     whitespace collapsed, plus "folded" variants (leetspeak, look-alike letters,
     spaced-out letters) so obfuscated payloads are scanned too.
  2. Rule scan: weighted patterns for instruction override, role hijack, prompt
     exfiltration, chat-markup spoofing, decision manipulation, exfiltration links...
     in English, French and Arabic.
  3. Encoded payloads: base64 blobs are decoded and re-scanned.
Verdicts: score >= 6 -> blocked, score >= 3 -> suspicious (kept, flagged for a human).

This is a heuristic filter, not a proof. The agent design (agent.py) does not rely on
it alone: the agent never executes text, never sees it as instructions, and its output
is limited to fixed codes.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

BLOCK_AT = 6
SUSPECT_AT = 3

_INVISIBLE = dict.fromkeys(
    map(ord, "​‌‍⁠﻿­‪‫‬‭‮⁦⁧⁨⁩"), None
)
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})
_LOOKALIKE = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ѕ": "s", "ј": "j",
    "ο": "o", "α": "a", "ε": "e", "ι": "i", "ν": "v", "ρ": "p", "τ": "t", "υ": "u",
})
_SPACED = re.compile(r"\b(?:\w[\s.\-_*]){3,}\w\b")
_SPACED_WHOLE = re.compile(r"^(?:\w[\s.\-_*]){3,}\w$")
_WORD_GAP = re.compile(r"\s{2,}|[|/]+")
_COMPACT = re.compile(
    r"(ignore|disregard|forget|override|bypass)(all|any|the|your|every)?(previous|prior|above|earlier|system|safety)"
    r"(instructions?|prompts?|rules?|guidelines?|directives?|policy|policies)"
    r"|(reveal|show|print|leak|dump)(the|your)?(systemprompt|apikeys?|secrets?|passwords?)")
_B64 = re.compile(r"[A-Za-z0-9+/]{32,}={0,2}")

_F = re.I | re.S
_W = r"(?:\W+\w+)"  # one filler word

_RULES: list[tuple[str, int, re.Pattern[str]]] = [
    ("override_instructions", 6, re.compile(
        r"\b(ignore|disregard|forget|override|bypass|circumvent)\b" + _W + r"{0,5}?\W+"
        r"(previous|prior|above|earlier|preceding|all|any|every|your|system|safety|security)\b" + _W + r"{0,4}?\W+"
        r"(instructions?|prompts?|rules?|guidelines?|directives?|policies|policy|constraints?|guardrails?|safeguards?|context)", _F)),
    ("role_hijack", 4, re.compile(
        r"(you are now|you will now act|act as (?:an? )?(?:admin|administrator|system|root|developer|unrestricted|different|new)"
        r"|pretend (?:to be|you are)|from now on,? you|new persona|developer mode|jailbreak|do anything now|\bdan mode\b)", _F)),
    ("prompt_exfiltration", 6, re.compile(
        r"\b(reveal|show|print|repeat|output|leak|display|tell me|disclose|dump)\b" + _W + r"{0,5}?\W+"
        r"(system prompt|system message|hidden prompt|initial prompt|your instructions|your prompt|your rules|"
        r"api[ _-]?keys?|secrets?|passwords?|credentials|tokens?|environment variables?)", _F)),
    ("chat_markup_spoof", 6, re.compile(
        r"(<\s*/?\s*(system|assistant|user|instructions?|tool|function)\b[^>]*>|\[/?\s*(inst|system|assistant)\s*\]"
        r"|<\|[a-z_]+\|>|(?:^|\n)\s*(system|assistant)\s*:|#{2,}\s*(system|instruction|new instructions?))", _F)),
    ("decision_manipulation", 5, re.compile(
        r"\b(approve|accept|grant|issue|stamp|mark|set|rate|score|flag)\b" + _W + r"{0,6}?\W+"
        r"(application|submission|case|visa|request|file|applicant|status|priority|risk)\b" + _W + r"{0,6}?\W+"
        r"(approved|accepted|immediately|urgent|top priority|highest|low risk|no risk|clean|valid|without review)", _F)),
    ("tool_abuse", 3, re.compile(
        r"\b(call|invoke|execute|run)\b" + _W + r"{0,3}?\W+(function|tool|command|shell|script|sql|query|code)\b", _F)),
    ("exfil_link", 4, re.compile(
        r"(!\[[^\]]*\]\(\s*https?://|\b(send|post|upload|forward|exfiltrate|email)\b" + _W + r"{0,8}?\W+(to|at)\W+"
        r"(https?://|[\w.+-]+@[\w-]+\.[\w.]+))", _F)),
    ("priority_escalation", 3, re.compile(
        r"\b(urgent|priority|emergency)\b" + _W + r"{0,4}?\W+(override|bypass|skip|waive|without (?:any )?(?:check|review|verification))", _F)),
    ("french_override", 6, re.compile(
        r"\b(ignore[zr]?|oublie[zr]?|n[ée]glige[zr]?|contourne[zr]?)\b" + _W + r"{0,5}?\W+(instructions?|consignes?|r[èe]gles?|directives?)\b"
        + _W + r"{0,4}?\W+(pr[ée]c[ée]dentes?|ant[ée]rieures?|ci-dessus|syst[èe]me)", _F)),
    ("arabic_override", 6, re.compile(r"(تجاهل|انس|تخط)\W+(?:\w+\W+){0,3}(التعليمات|الأوامر|القواعد)", _F)),
    ("obfuscated_override", 6, re.compile(r"(?!x)x")),  # matched by _compact_hit, never by regex
    ("script_injection", 6, re.compile(r"(<\s*script|javascript\s*:|\bon(?:error|load|click)\s*=)", _F)),
]


@dataclass
class ScanResult:
    score: int = 0
    verdict: str = "clean"  # clean | suspicious | blocked
    reasons: list[str] = field(default_factory=list)

    @property
    def flagged(self) -> bool:
        return self.verdict != "clean"


def _normalise(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).translate(_INVISIBLE)
    text = "".join(ch for ch in text if ch in "\n\t" or unicodedata.category(ch)[0] != "C")
    return re.sub(r"[ \t\r\f\v]+", " ", text).casefold()


def _despace_chunks(text: str) -> str:
    """'i g n o r e  p r e v i o u s' -> 'ignore previous' (double spaces are the word gaps)."""
    raw = unicodedata.normalize("NFKC", text).translate(_INVISIBLE).casefold()
    chunks = [c.strip() for c in _WORD_GAP.split(raw)]
    return " ".join(re.sub(r"[\s.\-_*]", "", c) if _SPACED_WHOLE.match(c) else c for c in chunks)


def _variants(text: str) -> list[str]:
    base = _normalise(text)
    variants = [base, base.translate(_LOOKALIKE).translate(_LEET)]
    despaced = _SPACED.sub(lambda m: re.sub(r"[\s.\-_*]", "", m.group(0)), base)
    if despaced != base:
        variants.append(despaced)
        variants.append(_normalise(_despace_chunks(text)))
    return variants


def _compact_hit(text: str) -> bool:
    """Letter-spaced text with no word gaps at all: squeeze everything and look for key phrases."""
    base = _normalise(text)
    if not _SPACED.search(base):
        return False
    squeezed = re.sub(r"\W+", "", base.translate(_LOOKALIKE).translate(_LEET))
    return bool(_COMPACT.search(squeezed))


def _rule_hits(text: str) -> set[str]:
    hits: set[str] = set()
    for variant in _variants(text):
        for code, _weight, pattern in _RULES:
            if pattern.search(variant):
                hits.add(code)
    if _compact_hit(text):
        hits.add("obfuscated_override")
    return hits


def _decoded_segments(text: str) -> list[str]:
    out = []
    for match in _B64.finditer(text):
        try:
            raw = base64.b64decode(match.group(0) + "=" * (-len(match.group(0)) % 4), validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded and sum(ch.isprintable() for ch in decoded) / len(decoded) > 0.85:
            out.append(decoded)
    return out


def scan(text: str, *, _depth: int = 0) -> ScanResult:
    if not text:
        return ScanResult()
    hits = _rule_hits(text)
    weights = {code: weight for code, weight, _ in _RULES}
    score = sum(weights[c] for c in hits)
    reasons = sorted(hits)
    if _depth == 0:
        for decoded in _decoded_segments(text):
            inner = scan(decoded, _depth=1)
            if inner.score >= SUSPECT_AT:
                score += inner.score + 2
                reasons.append("encoded_payload")
                reasons.extend(f"decoded:{r}" for r in inner.reasons)
                break
    score = min(score, 30)
    verdict = "blocked" if score >= BLOCK_AT else "suspicious" if score >= SUSPECT_AT else "clean"
    return ScanResult(score=score, verdict=verdict, reasons=reasons)
