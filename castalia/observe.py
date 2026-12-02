"""Build an observation from the shared catalog."""

from __future__ import annotations

from castalia.catalog import CATALOG
from castalia.models import Observation, Severity


def observe(
    check_id: str,
    *,
    evidence: list[str],
    title: str | None = None,
    why: str | None = None,
    fix: str | None = None,
    severity: Severity | None = None,
) -> Observation:
    copy = CATALOG[check_id]
    status = {"fail": "fail", "pass": "pass", "info": "info"}[copy.kind]
    return Observation(
        id=copy.id,
        status=status,
        severity=severity or copy.severity,
        title=title or copy.title,
        why=why or copy.why,
        fix=fix or copy.fix,
        who=copy.who,
        evidence=_trim(evidence),
    )


def _trim(evidence: list[str]) -> list[str]:
    trimmed: list[str] = []
    for item in evidence:
        text = " ".join(item.split())
        if len(text) > 400:
            text = text[:399].rstrip() + "…"
        trimmed.append(text)
    return trimmed
