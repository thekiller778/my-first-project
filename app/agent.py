"""Submission-feed review agent.

Takes a freshly submitted application and produces a triage report for human reviewers.

Safety design (the same applies if you later plug an LLM in behind `review`):
  * Data/instruction separation: submitted text is DATA. Nothing in it is executed,
    followed, or used to choose tools. The agent has no tools and no network access.
  * Guardrail first: every free-text field is scanned (guardrails.py) before use;
    flagged fields are excluded from analysis and force manual review.
  * Constrained output: the report contains only fixed flag codes, booleans and
    numbers. Free text can never flow into it, so an injected sentence cannot
    reach the reviewer's screen or influence downstream decisions.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import date, timedelta

from . import guardrails

FREE_TEXT_FIELDS = {
    "personal": ("address_line", "city"),
    "education": ("institution", "field_of_study", "statement"),
}
REQUIRED_DOCS = ("passport_scan", "diploma", "photo")


@dataclass
class ReviewReport:
    priority: str = "routine"  # routine | attention | manual_only
    completeness: int = 0  # percentage
    flags: list[str] = field(default_factory=list)  # fixed codes only
    checks: dict[str, bool] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _parse_date(value) -> date | None:
    try:
        return date.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None


def review(*, personal: dict, education: dict, documents: set[str]) -> ReviewReport:
    report = ReviewReport()
    flags: set[str] = set()

    # 1. Guardrail over every free-text field (also carries flags raised at save time).
    stages = {"personal": personal, "education": education}
    for stage, names in FREE_TEXT_FIELDS.items():
        for name in names:
            result = guardrails.scan(str(stages[stage].get(name, "")))
            if result.flagged:
                flags.add(f"injection_suspected:{stage}.{name}")
        for saved in stages[stage].get("_flags", []):
            flags.add(f"injection_suspected:{saved}")

    # 2. Structured checks on typed data only.
    expiry = _parse_date(personal.get("passport_expiry"))
    today = date.today()
    start, end = education.get("start_year"), education.get("end_year")
    checks = {
        "identity_complete": all(personal.get(k) for k in ("given_name", "family_name", "date_of_birth", "passport_number")),
        "education_complete": all(education.get(k) not in (None, "") for k in ("highest_level", "institution", "field_of_study")),
        "documents_complete": all(kind in documents for kind in REQUIRED_DOCS),
        "passport_valid_6_months": bool(expiry and expiry >= today + timedelta(days=183)),
        "education_dates_consistent": isinstance(start, int) and isinstance(end, int) and end >= start,
    }
    if not checks["passport_valid_6_months"]:
        flags.add("passport_expires_soon")
    if not checks["education_dates_consistent"]:
        flags.add("education_dates_inconsistent")
    if not checks["documents_complete"]:
        flags.add("documents_missing")

    report.checks = checks
    report.completeness = round(100 * sum(checks.values()) / len(checks))
    report.flags = sorted(flags)
    if any(f.startswith("injection_suspected") for f in flags):
        report.priority = "manual_only"
    elif flags:
        report.priority = "attention"
    return report
