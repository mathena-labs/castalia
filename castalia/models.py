"""Shared data types. Reports quote public records and never store a page body."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def parse_severity(value: str) -> Severity | None:
    """Return a threshold, or None when the gate is disabled (`none`)."""
    text = value.strip().lower()
    if text in {"none", "off", "never"}:
        return None
    try:
        return Severity(text)
    except ValueError as exc:
        allowed = ", ".join([item.value for item in Severity] + ["none"])
        raise ValueError(f"unknown severity {value!r}; expected one of: {allowed}") from exc


def meets_threshold(severity: Severity, threshold: Severity | None) -> bool:
    if threshold is None:
        return False
    return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold]


class Target(BaseModel):
    original: str
    domain: str
    ascii_domain: str
    note: str | None = None


class Observation(BaseModel):
    id: str
    status: str
    severity: Severity
    title: str
    why: str
    fix: str
    who: str
    evidence: list[str] = Field(default_factory=list)


class Grade(BaseModel):
    letter: str
    score: int
    label: str
    summary: str


class DnsAnswer(BaseModel):
    name: str
    rdtype: str
    rcode: str
    texts: list[str] = Field(default_factory=list)
    data: list[str] = Field(default_factory=list)
    has_rrsig: bool = False


class Certificate(BaseModel):
    present: bool = False
    trusted: bool = False
    self_signed: bool = False
    hostname_ok: bool = False
    not_before: datetime | None = None
    not_after: datetime | None = None
    signature_algorithm: str = "unknown"
    subject: str = ""
    issuer: str = ""
    sans: list[str] = Field(default_factory=list)
    tls_version: str | None = None


class PageFetch(BaseModel):
    requested_url: str
    status: int | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    location: str | None = None
    error: str | None = None
    cert: Certificate | None = None


class RdapSnapshot(BaseModel):
    source_url: str | None = None
    registrar: str | None = None
    expiration: datetime | None = None
    statuses: list[str] = Field(default_factory=list)
    error: str | None = None


class Report(BaseModel):
    version: str
    domain: str
    ascii_domain: str
    checked_at: datetime
    authorized: bool = True
    grade: Grade
    observations: list[Observation] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    diagnostics: list[str] = Field(default_factory=list)
    incomplete: bool = False
    sources: list[str] = Field(default_factory=list)
    dkim_selectors: list[str] = Field(default_factory=list)
    fail_on: str = "none"
    failed: bool = False

    def findings(self) -> list[Observation]:
        return [item for item in self.observations if item.status == "fail"]

    def infos(self) -> list[Observation]:
        return [item for item in self.observations if item.status == "info"]

    def passes(self) -> list[Observation]:
        return [item for item in self.observations if item.status == "pass"]
