"""Offline records for a fictional bakery. Nothing here is looked up."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from castalia.models import Certificate, DnsAnswer, PageFetch, RdapSnapshot, Target
from castalia.scan import run_check

NOW = datetime(2026, 12, 2, tzinfo=UTC)
DOMAIN = "northwind-bakery.example"


def dns_txt(name: str, *texts: str, rcode: str = "NOERROR") -> DnsAnswer:
    return DnsAnswer(name=name, rdtype="TXT", rcode=rcode, texts=list(texts))


def dns_data(name: str, rdtype: str, *data: str, rcode: str = "NOERROR", signed: bool = False) -> DnsAnswer:
    return DnsAnswer(name=name, rdtype=rdtype, rcode=rcode, data=list(data), has_rrsig=signed)


def certificate(**overrides) -> Certificate:
    base = dict(
        present=True,
        trusted=True,
        self_signed=False,
        hostname_ok=True,
        not_before=NOW - timedelta(days=30),
        not_after=NOW + timedelta(days=90),
        signature_algorithm="sha256WithRSAEncryption",
        subject="commonName=northwind-bakery.example",
        issuer="commonName=Example Hosting CA",
        sans=["northwind-bakery.example"],
        tls_version="TLSv1.3",
    )
    base.update(overrides)
    return Certificate(**base)


class MapDns:
    def __init__(self, answers: dict[tuple[str, str], DnsAnswer]):
        self.answers = answers
        self.calls: list[tuple[str, str]] = []

    def lookup(self, name: str, rdtype: str) -> DnsAnswer:
        self.calls.append((name, rdtype))
        return self.answers[(name, rdtype)]


class MapPage:
    def __init__(self, page: PageFetch):
        self.page = page
        self.calls: list[str] = []

    def fetch(self, domain: str) -> PageFetch:
        self.calls.append(domain)
        return self.page


class MapRdap:
    def __init__(self, snapshot: RdapSnapshot):
        self.snapshot = snapshot
        self.calls: list[str] = []

    def lookup(self, domain: str) -> RdapSnapshot:
        self.calls.append(domain)
        return self.snapshot


def target(domain: str = DOMAIN) -> Target:
    return Target(original=domain, domain=domain, ascii_domain=domain)


def neglected_clients():
    """A believable small-business setup with a D grade on 2 December 2026."""
    domain = DOMAIN
    answers = {
        (domain, "TXT"): dns_txt(domain, "v=spf1 include:_spf.google.com ~all"),
        (f"_dmarc.{domain}", "TXT"): dns_txt(f"_dmarc.{domain}", rcode="NXDOMAIN"),
        (f"google._domainkey.{domain}", "TXT"): dns_txt(
            f"google._domainkey.{domain}",
            "v=DKIM1; k=rsa; p=AAAA",
        ),
        (domain, "CAA"): dns_data(domain, "CAA", rcode="NOANSWER"),
        (domain, "DS"): dns_data(domain, "DS", rcode="NOANSWER"),
        (domain, "DNSKEY"): dns_data(domain, "DNSKEY", rcode="NOANSWER"),
        (domain, "SOA"): dns_data(domain, "SOA", "ns.example. host.example. 1 7200 600 1209600 3600"),
    }
    page = PageFetch(
        requested_url=f"https://{domain}/",
        status=200,
        headers={"x-content-type-options": "nosniff", "server": "nginx/1.18.0"},
        cert=certificate(not_after=NOW + timedelta(days=10)),
    )
    rdap = RdapSnapshot(
        source_url=f"https://rdap.iana.org/domain/{domain}",
        registrar="Example Registrar",
        expiration=NOW + timedelta(days=12),
        statuses=["active"],
    )
    return MapDns(answers), MapPage(page), MapRdap(rdap)


def clean_clients(now: datetime | None = None):
    moment = now or NOW
    domain = DOMAIN
    answers = {
        (domain, "TXT"): dns_txt(domain, "v=spf1 include:_spf.google.com -all"),
        (f"_dmarc.{domain}", "TXT"): dns_txt(
            f"_dmarc.{domain}",
            "v=DMARC1; p=reject; rua=mailto:dmarc@northwind-bakery.example; pct=100",
        ),
        (f"google._domainkey.{domain}", "TXT"): dns_txt(
            f"google._domainkey.{domain}",
            "v=DKIM1; k=rsa; p=AAAA",
        ),
        (domain, "CAA"): dns_data(domain, "CAA", '0 issue "letsencrypt.org"'),
        (domain, "DS"): dns_data(domain, "DS", "12345 13 2 ABCDEF"),
        (domain, "DNSKEY"): dns_data(domain, "DNSKEY", "256 3 13 ABCDEF"),
        (domain, "SOA"): dns_data(domain, "SOA", "ns.example. host.example. 1 2 3 4 5", signed=True),
    }
    headers = {
        "strict-transport-security": "max-age=15552000; includeSubDomains",
        "x-frame-options": "SAMEORIGIN",
        "x-content-type-options": "nosniff",
        "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
        "referrer-policy": "strict-origin-when-cross-origin",
    }
    page = PageFetch(
        requested_url=f"https://{domain}/",
        status=200,
        headers=headers,
        cert=certificate(not_before=moment - timedelta(days=10), not_after=moment + timedelta(days=200)),
    )
    rdap = RdapSnapshot(
        source_url=f"https://rdap.iana.org/domain/{domain}",
        registrar="Example Registrar",
        expiration=moment + timedelta(days=400),
        statuses=["active"],
    )
    return MapDns(answers), MapPage(page), MapRdap(rdap)


def neglected_report():
    dns, page, rdap = neglected_clients()
    return run_check(target(), selectors=["google"], dns=dns, page=page, rdap=rdap, now=NOW)


def clean_report(now: datetime | None = None):
    moment = now or NOW
    dns, page, rdap = clean_clients(moment)
    return run_check(target(), selectors=["google"], dns=dns, page=page, rdap=rdap, now=moment)
