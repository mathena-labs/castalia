"""Run the passive checks for one affirmed domain."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol

from castalia import __version__
from castalia.checks import check_caa, check_dkim, check_dmarc, check_dnssec, check_page, check_rdap, check_spf
from castalia.grade import grade_observations
from castalia.models import (
    SEVERITY_RANK,
    DnsAnswer,
    PageFetch,
    RdapSnapshot,
    Report,
    Target,
    meets_threshold,
    parse_severity,
)
from castalia.observe import observe


class DnsClient(Protocol):
    def lookup(self, name: str, rdtype: str) -> DnsAnswer: ...


class PageClient(Protocol):
    def fetch(self, domain: str) -> PageFetch: ...


class RdapClient(Protocol):
    def lookup(self, domain: str) -> RdapSnapshot: ...


def run_check(
    target: Target,
    *,
    selectors: list[str],
    dns: DnsClient,
    page: PageClient,
    rdap: RdapClient,
    now: datetime | None = None,
    fail_on: str = "none",
) -> Report:
    moment = now or datetime.now(UTC)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    domain = target.ascii_domain
    observations = []
    diagnostics: list[str] = []
    notes: list[str] = []
    if target.note:
        notes.append(target.note)
    if domain.count(".") >= 2:
        notes.append(
            "If this name is only the website and you send mail from a shorter name, run Castalia again "
            "on the email domain. SPF, DKIM, and DMARC are published on the name that sends the mail."
        )

    observations.extend(_take(check_spf(dns.lookup(domain, "TXT")), diagnostics))
    observations.extend(_take(check_dmarc(dns.lookup(f"_dmarc.{domain}", "TXT")), diagnostics))
    if selectors:
        for selector in selectors:
            answer = dns.lookup(f"{selector}._domainkey.{domain}", "TXT")
            observations.extend(_take(check_dkim(selector, answer), diagnostics))
    else:
        observations.append(
            observe(
                "CASTALIA-DKIM-003",
                evidence=["Pass --dkim-selector for each selector your email host documents."],
            )
        )
    observations.extend(_take(check_caa(dns.lookup(domain, "CAA")), diagnostics))
    observations.extend(
        _take(
            check_dnssec(
                dns.lookup(domain, "DS"),
                dns.lookup(domain, "DNSKEY"),
                dns.lookup(domain, "SOA"),
            ),
            diagnostics,
        )
    )
    observations.extend(check_page(page.fetch(domain), domain, moment))
    observations.extend(_take(check_rdap(rdap.lookup(domain), moment), diagnostics))

    ordered = sorted(observations, key=_order)
    incomplete = bool(diagnostics)
    grade = grade_observations(ordered, incomplete=incomplete)
    threshold = parse_severity(fail_on)
    failed = any(
        item.status == "fail" and meets_threshold(item.severity, threshold) for item in ordered
    )
    return Report(
        version=__version__,
        domain=target.domain,
        ascii_domain=domain,
        checked_at=moment,
        grade=grade,
        observations=ordered,
        notes=notes,
        diagnostics=diagnostics,
        incomplete=incomplete,
        sources=_sources(domain, selectors),
        dkim_selectors=list(selectors),
        fail_on=fail_on,
        failed=failed,
    )


def _take(result: tuple[list, list[str]], diagnostics: list[str]) -> list:
    found, problems = result
    diagnostics.extend(problems)
    return found


def _order(item) -> tuple:
    group = {"fail": 0, "info": 1, "pass": 2}[item.status]
    return (group, -SEVERITY_RANK[item.severity], item.id, item.title)


def _sources(domain: str, selectors: list[str]) -> list[str]:
    dkim = [
        f"DNS TXT at {selector}._domainkey.{domain} (DKIM selector {selector})" for selector in selectors
    ]
    if not dkim:
        dkim = ["DKIM was not queried because no selector was given."]
    return [
        f"DNS TXT at {domain} (SPF)",
        f"DNS TXT at _dmarc.{domain} (DMARC)",
        *dkim,
        f"DNS CAA at {domain}",
        f"DNS DS, DNSKEY, and SOA at {domain} (DNSSEC)",
        f"One HTTPS GET of https://{domain}/ on port 443",
        (
            f"RDAP for {domain} from the IANA bootstrap file "
            f"(https://rdap.iana.org/domain/{domain} only when that file names no HTTPS registry)"
        ),
    ]
