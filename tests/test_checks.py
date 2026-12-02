from datetime import timedelta

from castalia.checks import check_caa, check_dkim, check_dmarc, check_dnssec, check_page, check_rdap, check_spf
from castalia.models import PageFetch, RdapSnapshot
from tests.support import DOMAIN, NOW, certificate, dns_data, dns_txt


def test_spf_softfail_and_missing_and_plus_all():
    soft, _ = check_spf(dns_txt(DOMAIN, "v=spf1 include:_spf.google.com ~all"))
    assert [item.id for item in soft] == ["CASTALIA-SPF-004"]

    missing, _ = check_spf(dns_txt(DOMAIN, "google-site-verification=abc", rcode="NOERROR"))
    assert missing[0].id == "CASTALIA-SPF-001"

    opened, _ = check_spf(dns_txt(DOMAIN, "v=spf1 +all"))
    assert opened[0].id == "CASTALIA-SPF-002"
    assert opened[0].severity.value == "critical"

    neutral, _ = check_spf(dns_txt(DOMAIN, "v=spf1 ?all"))
    assert neutral[0].id == "CASTALIA-SPF-003"

    hard, _ = check_spf(dns_txt(DOMAIN, "v=spf1 -all"))
    assert hard[0].id == "CASTALIA-SPF-OK"

    many, _ = check_spf(dns_txt(DOMAIN, "v=spf1 a a a a a a a a a a a -all"))
    assert {item.id for item in many} == {"CASTALIA-SPF-006"}

    duplicate, _ = check_spf(dns_txt(DOMAIN, "v=spf1 -all", "v=spf1 ~all"))
    assert [item.id for item in duplicate] == ["CASTALIA-SPF-005"]

    skipped, diag = check_spf(dns_txt(DOMAIN, rcode="TIMEOUT"))
    assert skipped == []
    assert "not graded" in diag[0]


def test_spf_lookup_count_does_not_chase_includes():
    record = "v=spf1 " + " ".join(f"include:mail{i}.example" for i in range(11)) + " -all"
    found, _ = check_spf(dns_txt(DOMAIN, record))
    assert any(item.id == "CASTALIA-SPF-006" for item in found)
    assert "include: chains" in found[0].why or "include:" in found[-1].why


def test_dmarc_policy_reports_and_duplicates():
    missing, _ = check_dmarc(dns_txt(f"_dmarc.{DOMAIN}", rcode="NXDOMAIN"))
    assert missing[0].id == "CASTALIA-DMARC-001"

    none, _ = check_dmarc(dns_txt(f"_dmarc.{DOMAIN}", "v=DMARC1; p=none; rua=mailto:a@example"))
    assert [item.id for item in none] == ["CASTALIA-DMARC-002"]

    no_report, _ = check_dmarc(dns_txt(f"_dmarc.{DOMAIN}", "v=DMARC1; p=reject"))
    assert [item.id for item in no_report] == ["CASTALIA-DMARC-003"]

    partial, _ = check_dmarc(dns_txt(f"_dmarc.{DOMAIN}", "v=DMARC1; p=quarantine; rua=mailto:a@example; pct=50"))
    assert [item.id for item in partial] == ["CASTALIA-DMARC-004"]

    duplicate, _ = check_dmarc(dns_txt(f"_dmarc.{DOMAIN}", "v=DMARC1; p=reject", "v=DMARC1; p=none"))
    assert [item.id for item in duplicate] == ["CASTALIA-DMARC-005"]

    good, _ = check_dmarc(dns_txt(f"_dmarc.{DOMAIN}", "V=DMARC1; P=Reject; rua=mailto:a@example"))
    assert good[0].id == "CASTALIA-DMARC-OK"


def test_dkim_only_checks_the_named_selector():
    missing, _ = check_dkim("google", dns_txt(f"google._domainkey.{DOMAIN}", rcode="NXDOMAIN"))
    assert missing[0].id == "CASTALIA-DKIM-001"
    assert "google" in missing[0].title

    revoked, _ = check_dkim("google", dns_txt(f"google._domainkey.{DOMAIN}", "v=DKIM1; p="))
    assert revoked[0].id == "CASTALIA-DKIM-002"

    testing, _ = check_dkim("selector1", dns_txt("selector1._domainkey." + DOMAIN, "v=DKIM1; p=AAAA; t=y"))
    assert testing[0].id == "CASTALIA-DKIM-004"

    good, _ = check_dkim("google", dns_txt(f"google._domainkey.{DOMAIN}", "v=DKIM1; p=AAAA"))
    assert good[0].id == "CASTALIA-DKIM-OK"

    skipped, diag = check_dkim("google", dns_txt("google._domainkey." + DOMAIN, rcode="SERVFAIL"))
    assert skipped == []
    assert "not graded" in diag[0]


def test_caa_and_dnssec():
    missing, _ = check_caa(dns_data(DOMAIN, "CAA", rcode="NOANSWER"))
    assert missing[0].id == "CASTALIA-CAA-001"
    present, _ = check_caa(dns_data(DOMAIN, "CAA", '0 issue "letsencrypt.org"'))
    assert present[0].id == "CASTALIA-CAA-OK"

    unsigned, _ = check_dnssec(
        dns_data(DOMAIN, "DS", rcode="NOANSWER"),
        dns_data(DOMAIN, "DNSKEY", rcode="NOANSWER"),
        dns_data(DOMAIN, "SOA", "soa"),
    )
    assert unsigned[0].id == "CASTALIA-DNSSEC-001"

    no_ds, _ = check_dnssec(
        dns_data(DOMAIN, "DS", rcode="NOANSWER"),
        dns_data(DOMAIN, "DNSKEY", "256 3 13 KEY"),
        dns_data(DOMAIN, "SOA", "soa", signed=True),
    )
    assert no_ds[0].id == "CASTALIA-DNSSEC-002"

    broken, _ = check_dnssec(
        dns_data(DOMAIN, "DS", "1 13 2 AB"),
        dns_data(DOMAIN, "DNSKEY", rcode="NOANSWER"),
        dns_data(DOMAIN, "SOA", "soa"),
    )
    assert broken[0].id == "CASTALIA-DNSSEC-003"

    no_sig, _ = check_dnssec(
        dns_data(DOMAIN, "DS", "1 13 2 AB"),
        dns_data(DOMAIN, "DNSKEY", "256 3 13 KEY"),
        dns_data(DOMAIN, "SOA", "soa", signed=False),
    )
    assert no_sig[0].id == "CASTALIA-DNSSEC-004"

    unknown, _ = check_dnssec(
        dns_data(DOMAIN, "DS", "1 13 2 AB"),
        dns_data(DOMAIN, "DNSKEY", "256 3 13 KEY"),
        dns_data(DOMAIN, "SOA", rcode="TIMEOUT"),
    )
    assert unknown[0].id == "CASTALIA-DNSSEC-005"

    signed, _ = check_dnssec(
        dns_data(DOMAIN, "DS", "1 13 2 AB"),
        dns_data(DOMAIN, "DNSKEY", "256 3 13 KEY"),
        dns_data(DOMAIN, "SOA", "soa", signed=True),
    )
    assert signed[0].id == "CASTALIA-DNSSEC-OK"

    skipped, diag = check_dnssec(
        dns_data(DOMAIN, "DS", rcode="TIMEOUT"),
        dns_data(DOMAIN, "DNSKEY", "256 3 13 KEY"),
        dns_data(DOMAIN, "SOA", "soa", signed=True),
    )
    assert skipped == []
    assert "not graded" in diag[0]


def test_certificate_expiry_name_and_trust():
    expired = _page(certificate(not_after=NOW - timedelta(days=1)))
    assert "CASTALIA-TLS-002" in _ids(expired)
    assert "CASTALIA-TLS-006" not in _ids(expired)
    assert "CASTALIA-TLS-003" not in _ids(expired)

    soon = _page(certificate(not_after=NOW + timedelta(days=10)))
    assert "CASTALIA-TLS-003" in _ids(soon)

    month = _page(certificate(not_after=NOW + timedelta(days=20)))
    assert "CASTALIA-TLS-004" in _ids(month)

    mismatch = _page(certificate(hostname_ok=False, sans=["other.example"]))
    assert "CASTALIA-TLS-005" in _ids(mismatch)

    untrusted = _page(certificate(trusted=False, self_signed=True, issuer="commonName=northwind-bakery.example"))
    assert "CASTALIA-TLS-006" in _ids(untrusted)

    weak = _page(certificate(signature_algorithm="sha1WithRSAEncryption"))
    assert "CASTALIA-TLS-007" in _ids(weak)

    future = _page(certificate(not_before=NOW + timedelta(days=2)))
    assert "CASTALIA-TLS-008" in _ids(future)

    down = check_page(PageFetch(requested_url=f"https://{DOMAIN}/", error="HTTPS connection failed."), DOMAIN, NOW)
    assert [item.id for item in down] == ["CASTALIA-TLS-001"]


def test_headers_and_one_redirect_are_not_followed():
    http = _page(certificate(), status=301, location="http://northwind-bakery.example/")
    ids = _ids(http)
    assert "CASTALIA-HTTP-001" in ids
    assert "CASTALIA-HDR-001" not in ids

    offsite = _page(certificate(), status=302, location="https://checkout.example/pay", headers={})
    assert "CASTALIA-HTTP-003" in _ids(offsite)
    assert "CASTALIA-HDR-001" in _ids(offsite)

    same = _page(certificate(), status=301, location="https://northwind-bakery.example/home", headers={})
    assert "CASTALIA-HTTP-004" in _ids(same)

    error = _page(certificate(), status=503, headers={})
    assert "CASTALIA-HTTP-002" in _ids(error)

    protected = _page(
        certificate(),
        headers={
            "strict-transport-security": "max-age=15552000",
            "content-security-policy": "frame-ancestors 'none'",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
        },
    )
    ids = _ids(protected)
    assert "CASTALIA-HDR-HSTS-OK" in ids
    assert "CASTALIA-HDR-FRAME-OK" in ids
    assert "CASTALIA-HDR-XCTO-OK" in ids
    assert "CASTALIA-HDR-CSP-OK" in ids
    assert "CASTALIA-HDR-REF-OK" in ids
    assert "CASTALIA-HTTP-OK" in ids

    off = _page(certificate(), headers={"strict-transport-security": "max-age=0"})
    assert "CASTALIA-HDR-002" in _ids(off)

    banner = _page(certificate(), headers={"server": "nginx/1.18.0", "x-powered-by": "PHP/8.2"})
    assert "CASTALIA-HDR-007" in _ids(banner)


def test_rdap_windows_and_deletion_status():
    expired, _ = check_rdap(_rdap(NOW - timedelta(days=1)), NOW)
    assert expired[0].id == "CASTALIA-RDAP-001"

    deleting, _ = check_rdap(_rdap(NOW + timedelta(days=200), statuses=["redemption period"]), NOW)
    assert deleting[0].id == "CASTALIA-RDAP-001"

    high, _ = check_rdap(_rdap(NOW + timedelta(days=12)), NOW)
    assert high[0].id == "CASTALIA-RDAP-002"

    medium, _ = check_rdap(_rdap(NOW + timedelta(days=25)), NOW)
    assert medium[0].id == "CASTALIA-RDAP-003"

    low, _ = check_rdap(_rdap(NOW + timedelta(days=50)), NOW)
    assert low[0].id == "CASTALIA-RDAP-004"

    quiet, _ = check_rdap(_rdap(None), NOW)
    assert quiet[0].id == "CASTALIA-RDAP-005"

    good, _ = check_rdap(_rdap(NOW + timedelta(days=90)), NOW)
    assert good[0].id == "CASTALIA-RDAP-OK"
    assert "Example Registrar" in good[0].evidence[0]

    skipped, diag = check_rdap(
        RdapSnapshot(error="The registration lookup did not answer. Domain expiry was not graded."),
        NOW,
    )
    assert skipped == []
    assert diag


def _page(cert, *, status=200, location=None, headers=None):
    return check_page(
        PageFetch(
            requested_url=f"https://{DOMAIN}/",
            status=status,
            location=location,
            headers={} if headers is None else headers,
            cert=cert,
        ),
        DOMAIN,
        NOW,
    )


def _ids(items):
    return {item.id for item in items}


def _rdap(expiration, statuses=None):
    return RdapSnapshot(
        source_url=f"https://rdap.iana.org/domain/{DOMAIN}",
        registrar="Example Registrar",
        expiration=expiration,
        statuses=statuses or ["active"],
    )
