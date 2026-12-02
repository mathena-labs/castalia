from datetime import timedelta

from castalia.catalog import CATALOG
from castalia.checks import check_caa, check_dkim, check_dmarc, check_dnssec, check_page, check_rdap, check_spf
from castalia.models import PageFetch, RdapSnapshot
from castalia.observe import observe
from tests.support import DOMAIN, NOW, certificate, dns_data, dns_txt


def test_catalog_ids_are_unique_and_explained():
    assert len(CATALOG) == len(set(CATALOG))
    for item in CATALOG.values():
        assert item.title
        assert item.why
        assert item.fix
        assert item.kind in {"fail", "info", "pass"}


def test_every_problem_id_can_be_produced():
    fired = {observe("CASTALIA-DKIM-003", evidence=["none"]).id}
    samples = [
        check_spf(dns_txt(DOMAIN, rcode="NOERROR"))[0],
        check_spf(dns_txt(DOMAIN, "v=spf1 +all"))[0],
        check_spf(dns_txt(DOMAIN, "v=spf1 ?all"))[0],
        check_spf(dns_txt(DOMAIN, "v=spf1 ~all"))[0],
        check_spf(dns_txt(DOMAIN, "v=spf1 -all", "v=spf1 a -all"))[0],
        check_spf(dns_txt(DOMAIN, "v=spf1 " + " ".join(["a"] * 11) + " -all"))[0],
        check_spf(dns_txt(DOMAIN, "v=spf1 include:_spf.example.com"))[0],
        check_dmarc(dns_txt("_dmarc." + DOMAIN, rcode="NXDOMAIN"))[0],
        check_dmarc(dns_txt("_dmarc." + DOMAIN, "v=DMARC1; p=none"))[0],
        check_dmarc(dns_txt("_dmarc." + DOMAIN, "v=DMARC1; p=reject"))[0],
        check_dmarc(dns_txt("_dmarc." + DOMAIN, "v=DMARC1; p=reject; rua=mailto:a@example; pct=10"))[0],
        check_dmarc(dns_txt("_dmarc." + DOMAIN, "v=DMARC1; p=none", "v=DMARC1; p=reject"))[0],
        check_dkim("google", dns_txt("google._domainkey." + DOMAIN, rcode="NXDOMAIN"))[0],
        check_dkim("google", dns_txt("google._domainkey." + DOMAIN, "v=DKIM1; p="))[0],
        check_dkim("google", dns_txt("google._domainkey." + DOMAIN, "v=DKIM1; p=AAAA; t=y"))[0],
        check_caa(dns_data(DOMAIN, "CAA", rcode="NOANSWER"))[0],
        _dnssec("NOANSWER", "NOANSWER", "NOERROR"),
        _dnssec("NOANSWER", "NOERROR", "NOERROR", key_data="key"),
        _dnssec("NOERROR", "NOANSWER", "NOERROR", ds_data="ds"),
        _dnssec("NOERROR", "NOERROR", "NOERROR", ds_data="ds", key_data="key"),
        _dnssec("NOERROR", "NOERROR", "TIMEOUT", ds_data="ds", key_data="key"),
        check_page(PageFetch(requested_url="https://example.com/", error="down"), DOMAIN, NOW),
        check_rdap(RdapSnapshot(expiration=NOW), NOW)[0],
        check_rdap(RdapSnapshot(), NOW)[0],
    ]
    pages = [
        certificate(not_after=NOW - timedelta(days=1)),
        certificate(not_after=NOW + timedelta(days=5)),
        certificate(not_after=NOW + timedelta(days=20)),
        certificate(hostname_ok=False),
        certificate(trusted=False, not_after=NOW + timedelta(days=90)),
        certificate(signature_algorithm="sha1WithRSAEncryption"),
        certificate(not_before=NOW + timedelta(days=3)),
    ]
    for cert in pages:
        samples.append(_web(200, cert=cert))
    samples.append(_web(301, location="http://x/"))
    samples.append(_web(302, location="https://other.example/", headers={"server": "x"}))
    samples.append(_web(301, location="/home"))
    samples.append(_web(500, headers={"strict-transport-security": "max-age=0"}))
    for days, status in ((10, None), (20, None), (40, None), (90, ["active"])):
        when = NOW + timedelta(days=days)
        samples.append(check_rdap(RdapSnapshot(expiration=when, statuses=status or ["active"]), NOW)[0])
    for group in samples:
        for item in group:
            fired.add(item.id)
    problems = {item.id for item in CATALOG.values() if item.kind != "pass"}
    assert problems - fired == set()


def _dnssec(ds: str, key: str, soa: str, *, ds_data: str | None = None, key_data: str | None = None):
    return check_dnssec(
        dns_data(DOMAIN, "DS", *([ds_data] if ds_data else []), rcode=ds),
        dns_data(DOMAIN, "DNSKEY", *([key_data] if key_data else []), rcode=key),
        dns_data(DOMAIN, "SOA", "x", rcode=soa),
    )[0]


def _web(status: int, *, cert=None, location: str | None = None, headers: dict | None = None):
    return check_page(
        PageFetch(
            requested_url="https://x/",
            status=status,
            location=location,
            cert=cert or certificate(),
            headers=headers or {},
        ),
        DOMAIN,
        NOW,
    )
