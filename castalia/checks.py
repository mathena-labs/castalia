"""Passive check logic. Callers pass records they already collected."""

from __future__ import annotations

from datetime import datetime, timedelta

from castalia.models import Certificate, DnsAnswer, Observation, PageFetch, RdapSnapshot
from castalia.observe import observe
from castalia.parse import (
    all_qualifier,
    deletion_status,
    dkim_key_state,
    dmarc_records,
    frame_protected,
    hsts_max_age,
    is_weak_signature,
    lookup_terms,
    redirect_kind,
    spf_records,
    tag_map,
)

_FAILURES = {"TIMEOUT", "SERVFAIL", "REFUSED"}


def check_spf(answer: DnsAnswer) -> tuple[list[Observation], list[str]]:
    if answer.rcode in _FAILURES:
        return [], [f"The SPF lookup did not answer ({answer.rcode}). SPF was not graded."]
    records = spf_records(answer.texts)
    if not records:
        return [observe("CASTALIA-SPF-001", evidence=[f"No TXT record at {answer.name} starts with v=spf1."])], []
    if len(records) > 1:
        evidence = [f"Record {index}: {record}" for index, record in enumerate(records, start=1)]
        return [observe("CASTALIA-SPF-005", evidence=evidence)], []
    record = records[0]
    found: list[Observation] = []
    qualifier = all_qualifier(record)
    if qualifier == "+":
        found.append(observe("CASTALIA-SPF-002", evidence=[record]))
    elif qualifier == "?":
        found.append(observe("CASTALIA-SPF-003", evidence=[record]))
    elif qualifier == "~":
        found.append(observe("CASTALIA-SPF-004", evidence=[record]))
    elif qualifier is None:
        found.append(observe("CASTALIA-SPF-007", evidence=[record]))
    terms = lookup_terms(record)
    if len(terms) > 10:
        preview = ", ".join(terms[:12])
        found.append(
            observe(
                "CASTALIA-SPF-006",
                evidence=[f"{len(terms)} lookup terms in the record: {preview}"],
            )
        )
    if not found:
        found.append(observe("CASTALIA-SPF-OK", evidence=[record]))
    return found, []


def check_dmarc(answer: DnsAnswer) -> tuple[list[Observation], list[str]]:
    if answer.rcode in _FAILURES:
        return [], [f"The DMARC lookup did not answer ({answer.rcode}). DMARC was not graded."]
    records = dmarc_records(answer.texts)
    if not records:
        return [
            observe(
                "CASTALIA-DMARC-001",
                evidence=[f"No TXT record at {answer.name} starts with v=DMARC1."],
            )
        ], []
    if len(records) > 1:
        evidence = [f"Record {index}: {record}" for index, record in enumerate(records, start=1)]
        return [observe("CASTALIA-DMARC-005", evidence=evidence)], []
    record = records[0]
    tags = tag_map(record)
    found: list[Observation] = []
    policy = tags.get("p", "").lower()
    if policy == "none":
        found.append(observe("CASTALIA-DMARC-002", evidence=[record]))
    elif policy not in {"quarantine", "reject"}:
        found.append(
            observe(
                "CASTALIA-DMARC-001",
                evidence=[record],
                why=(
                    "A DMARC record is published, and it has no usable p= policy. "
                    "Receivers need p=none, p=quarantine, or p=reject."
                ),
            )
        )
    if "rua" not in tags and "ruf" not in tags:
        found.append(observe("CASTALIA-DMARC-003", evidence=[record]))
    pct = tags.get("pct")
    if pct is not None:
        try:
            covers_all = int(pct) >= 100
        except ValueError:
            covers_all = False
        if not covers_all:
            found.append(observe("CASTALIA-DMARC-004", evidence=[f"pct={pct}"]))
    if not found:
        found.append(observe("CASTALIA-DMARC-OK", evidence=[record]))
    return found, []


def check_dkim(selector: str, answer: DnsAnswer) -> tuple[list[Observation], list[str]]:
    if answer.rcode in _FAILURES:
        return [], [f"The DKIM lookup for {selector} did not answer ({answer.rcode}). That selector was not graded."]
    title_name = f"DKIM selector {selector}"
    if answer.rcode in {"NXDOMAIN", "NOANSWER"} or not answer.texts:
        return [
            observe(
                "CASTALIA-DKIM-001",
                title=f"{title_name} has no published key",
                evidence=[f"No TXT record at {answer.name}."],
            )
        ], []
    record = " ".join(text.strip() for text in answer.texts)
    state = dkim_key_state(record)
    if state == "revoked":
        return [
            observe(
                "CASTALIA-DKIM-002",
                title=f"{title_name} is revoked",
                evidence=[f"{selector}: p= is empty"],
            )
        ], []
    if state == "missing":
        return [
            observe(
                "CASTALIA-DKIM-001",
                title=f"{title_name} has no published key",
                evidence=[f"{selector}: the TXT record has no p= key"],
            )
        ], []
    if state == "testing":
        return [
            observe(
                "CASTALIA-DKIM-004",
                title=f"{title_name} is still marked as testing",
                evidence=[f"{selector}: t=y"],
            )
        ], []
    return [
        observe(
            "CASTALIA-DKIM-OK",
            title=f"{title_name} is published",
            evidence=[f"A DKIM key is published for selector {selector}."],
        )
    ], []


def check_caa(answer: DnsAnswer) -> tuple[list[Observation], list[str]]:
    if answer.rcode in _FAILURES:
        return [], [f"The CAA lookup did not answer ({answer.rcode}). CAA was not graded."]
    if answer.rcode in {"NXDOMAIN", "NOANSWER"} or not answer.data:
        return [observe("CASTALIA-CAA-001", evidence=[f"No CAA record at {answer.name}."])], []
    return [observe("CASTALIA-CAA-OK", evidence=answer.data)], []


def check_dnssec(ds: DnsAnswer, dnskey: DnsAnswer, soa: DnsAnswer) -> tuple[list[Observation], list[str]]:
    failed = [item for item in (ds, dnskey) if item.rcode in _FAILURES]
    if failed:
        names = ", ".join(f"{item.rdtype} {item.rcode}" for item in failed)
        return [], [f"The DNSSEC lookup did not answer ({names}). DNSSEC was not graded."]
    has_ds = bool(ds.data) and ds.rcode == "NOERROR"
    has_key = bool(dnskey.data) and dnskey.rcode == "NOERROR"
    if not has_ds and not has_key:
        return [observe("CASTALIA-DNSSEC-001", evidence=["No DS record and no DNSKEY record."])], []
    if has_key and not has_ds:
        return [
            observe(
                "CASTALIA-DNSSEC-002",
                evidence=[f"{len(dnskey.data)} DNSKEY record(s), no DS record."],
            )
        ], []
    if has_ds and not has_key:
        return [
            observe(
                "CASTALIA-DNSSEC-003",
                evidence=[f"{len(ds.data)} DS record(s), no DNSKEY record."],
            )
        ], []
    if soa.rcode in _FAILURES:
        return [
            observe(
                "CASTALIA-DNSSEC-005",
                evidence=["DS and DNSKEY are published. The SOA lookup did not answer."],
            )
        ], []
    if not soa.has_rrsig:
        return [
            observe(
                "CASTALIA-DNSSEC-004",
                evidence=["DS and DNSKEY are published. The SOA answer included no RRSIG."],
            )
        ], []
    return [
        observe(
            "CASTALIA-DNSSEC-OK",
            evidence=["DS, DNSKEY, and an RRSIG on the SOA answer are published."],
        )
    ], []


def check_page(page: PageFetch, domain: str, now: datetime) -> list[Observation]:
    if page.cert is None or not page.cert.present:
        detail = page.error or "The connection produced no certificate."
        return [observe("CASTALIA-TLS-001", evidence=[detail])]
    found = _check_certificate(page.cert, now)
    if page.status is None:
        if page.error and not found:
            found.append(observe("CASTALIA-TLS-001", evidence=[page.error]))
        return found
    if page.status in {301, 302, 303, 307, 308}:
        kind = redirect_kind(domain, page.location)
        if kind == "http":
            found.append(
                observe(
                    "CASTALIA-HTTP-001",
                    evidence=[f"HTTP {page.status} Location: {page.location}"],
                )
            )
            return found
        if kind == "offsite":
            found.append(
                observe(
                    "CASTALIA-HTTP-003",
                    evidence=[f"HTTP {page.status} Location: {page.location}"],
                )
            )
        elif kind == "same-host":
            found.append(
                observe(
                    "CASTALIA-HTTP-004",
                    evidence=[f"HTTP {page.status} Location: {page.location or '/'}"],
                )
            )
    if page.status >= 400:
        found.append(observe("CASTALIA-HTTP-002", evidence=[f"HTTP {page.status}"]))
    elif page.status < 300:
        found.append(observe("CASTALIA-HTTP-OK", evidence=[f"HTTP {page.status} for {page.requested_url}"]))
    found.extend(_check_headers(page.headers))
    return found


def check_rdap(snapshot: RdapSnapshot, now: datetime) -> tuple[list[Observation], list[str]]:
    if snapshot.error:
        return [], [snapshot.error]
    if deletion_status(snapshot.statuses) or (
        snapshot.expiration is not None and snapshot.expiration <= now
    ):
        evidence = _rdap_evidence(snapshot)
        return [observe("CASTALIA-RDAP-001", evidence=evidence)], []
    if snapshot.expiration is None:
        return [observe("CASTALIA-RDAP-005", evidence=_rdap_evidence(snapshot))], []
    remaining = snapshot.expiration - now
    evidence = _rdap_evidence(snapshot)
    if remaining <= timedelta(days=14):
        return [observe("CASTALIA-RDAP-002", evidence=evidence)], []
    if remaining <= timedelta(days=30):
        return [observe("CASTALIA-RDAP-003", evidence=evidence)], []
    if remaining <= timedelta(days=60):
        return [observe("CASTALIA-RDAP-004", evidence=evidence)], []
    return [observe("CASTALIA-RDAP-OK", evidence=evidence)], []


def _check_certificate(cert: Certificate, now: datetime) -> list[Observation]:
    found: list[Observation] = []
    expired = cert.not_after is not None and cert.not_after <= now
    not_yet = cert.not_before is not None and cert.not_before > now
    if expired:
        found.append(observe("CASTALIA-TLS-002", evidence=[_cert_dates(cert)]))
    elif cert.not_after is not None:
        remaining = cert.not_after - now
        if remaining <= timedelta(days=14):
            found.append(observe("CASTALIA-TLS-003", evidence=[_cert_dates(cert)]))
        elif remaining <= timedelta(days=30):
            found.append(observe("CASTALIA-TLS-004", evidence=[_cert_dates(cert)]))
    if not_yet:
        found.append(observe("CASTALIA-TLS-008", evidence=[_cert_dates(cert)]))
    if not cert.hostname_ok:
        names = ", ".join(cert.sans) or cert.subject or "no DNS name on the certificate"
        found.append(observe("CASTALIA-TLS-005", evidence=[f"Names presented: {names}"]))
    if not cert.trusted and not expired:
        reason = "The certificate is self-signed." if cert.self_signed else f"Issuer: {cert.issuer or 'unknown'}"
        found.append(observe("CASTALIA-TLS-006", evidence=[reason]))
    if is_weak_signature(cert.signature_algorithm):
        found.append(
            observe("CASTALIA-TLS-007", evidence=[f"Signature algorithm: {cert.signature_algorithm}"])
        )
    if not found:
        found.append(observe("CASTALIA-TLS-OK", evidence=[_cert_dates(cert), f"Issuer: {cert.issuer}"]))
    return found


def _check_headers(headers: dict[str, str]) -> list[Observation]:
    found: list[Observation] = []
    hsts = headers.get("strict-transport-security")
    if not hsts:
        found.append(observe("CASTALIA-HDR-001", evidence=["Strict-Transport-Security was not sent."]))
    else:
        max_age = hsts_max_age(hsts)
        if max_age is None or max_age <= 0:
            found.append(observe("CASTALIA-HDR-002", evidence=[hsts]))
        else:
            found.append(observe("CASTALIA-HDR-HSTS-OK", evidence=[hsts]))
    if frame_protected(headers):
        evidence = headers.get("x-frame-options") or headers.get("content-security-policy", "")
        found.append(observe("CASTALIA-HDR-FRAME-OK", evidence=[evidence]))
    else:
        found.append(observe("CASTALIA-HDR-003", evidence=["No X-Frame-Options or frame-ancestors."]))
    if headers.get("x-content-type-options", "").lower() == "nosniff":
        found.append(observe("CASTALIA-HDR-XCTO-OK", evidence=["X-Content-Type-Options: nosniff"]))
    else:
        found.append(observe("CASTALIA-HDR-004", evidence=["X-Content-Type-Options: nosniff was not sent."]))
    if "content-security-policy" in headers:
        found.append(observe("CASTALIA-HDR-CSP-OK", evidence=[headers["content-security-policy"]]))
    else:
        found.append(observe("CASTALIA-HDR-005", evidence=["Content-Security-Policy was not sent."]))
    if "referrer-policy" in headers:
        found.append(observe("CASTALIA-HDR-REF-OK", evidence=[headers["referrer-policy"]]))
    else:
        found.append(observe("CASTALIA-HDR-006", evidence=["Referrer-Policy was not sent."]))
    banners = []
    if headers.get("server"):
        banners.append(f"Server: {headers['server']}")
    if headers.get("x-powered-by"):
        banners.append(f"X-Powered-By: {headers['x-powered-by']}")
    if banners:
        found.append(observe("CASTALIA-HDR-007", evidence=banners))
    return found


def _cert_dates(cert: Certificate) -> str:
    end = cert.not_after.date().isoformat() if cert.not_after else "unknown"
    version = f", {cert.tls_version}" if cert.tls_version else ""
    return f"Certificate end date {end}{version}. Signature {cert.signature_algorithm}."


def _rdap_evidence(snapshot: RdapSnapshot) -> list[str]:
    lines = []
    if snapshot.registrar:
        lines.append(f"Registrar: {snapshot.registrar}")
    if snapshot.expiration:
        lines.append(f"Expiration: {snapshot.expiration.date().isoformat()}")
    if snapshot.statuses:
        lines.append("Status: " + ", ".join(snapshot.statuses))
    if snapshot.source_url:
        lines.append(f"Source: {snapshot.source_url}")
    return lines or ["The registration record did not include an expiration event."]
