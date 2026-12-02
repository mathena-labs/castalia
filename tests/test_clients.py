import ssl
import urllib.error
from datetime import UTC, datetime

import pytest
from castalia.checks import check_rdap
from castalia.clients import (
    DnsLive,
    ExchangeResult,
    _exchange,
    build_request,
    fetch_page,
    lookup_rdap,
    query_dns,
    rdap_base_for,
)
from castalia.models import DnsAnswer
from castalia.parse import parse_http_message


def test_homepage_request_is_one_get_of_the_root():
    request = build_request("Example.COM")
    assert request.count(b"GET ") == 1
    assert request.startswith(b"GET / HTTP/1.1\r\n")
    assert b"Host: Example.COM\r\n" in request
    assert b"Connection: close\r\n" in request
    assert b"GET /" in request and b"GET /index" not in request


def test_exchange_sends_that_request_once_and_stops_at_the_headers():
    response = b"HTTP/1.1 200 OK\r\nServer: demo\r\n\r\n<html>ignored"
    holder = {}

    class FakeTls:
        def __init__(self):
            self.sent = b""
            self._buffer = response

        def sendall(self, data):
            self.sent += data

        def recv(self, size):
            chunk = self._buffer[:size]
            self._buffer = self._buffer[size:]
            return chunk

        def getpeercert(self, binary_form=False):
            if binary_form:
                return b""
            return {"notAfter": "Nov  2 00:00:00 2027 GMT"}

        def version(self):
            return "TLSv1.3"

        def close(self):
            pass

    class FakeContext:
        def __init__(self):
            self.check_hostname = True
            self.verify_mode = ssl.CERT_REQUIRED
            self.tls = FakeTls()

        def wrap_socket(self, sock, server_hostname=None):
            assert server_hostname == "example.com"
            return self.tls

    def factory():
        context = FakeContext()
        holder["context"] = context
        return context

    def connect(address, timeout):
        assert address == ("example.com", 443)
        assert timeout == 10

        class Sock:
            def close(self):
                pass

        return Sock()

    result = _exchange("example.com", verify=True, connect=connect, context_factory=factory)
    sent = holder["context"].tls.sent
    assert sent == build_request("example.com")
    status, headers, location = parse_http_message(result.headers)
    assert status == 200
    assert headers["server"] == "demo"
    assert location is None
    assert b"<html>" not in result.headers

    quiet = _exchange("example.com", verify=False, connect=connect, context_factory=factory)
    assert holder["context"].tls.sent == b""
    assert quiet.headers is None


def test_failed_trust_reads_the_certificate_and_does_not_request_the_page():
    calls = []

    def exchange(domain, *, verify):
        calls.append(verify)
        if verify:
            error = ssl.SSLCertVerificationError("certificate has expired")
            error.verify_code = 10
            raise error
        return ExchangeResult(
            peer={
                "subject": ((("commonName", "example.com"),),),
                "issuer": ((("commonName", "Example CA"),),),
                "notBefore": "Nov  2 00:00:00 2020 GMT",
                "notAfter": "Nov  2 00:00:00 2021 GMT",
                "subjectAltName": (("DNS", "example.com"),),
            },
            der=None,
            tls_version="TLSv1.2",
            headers=b"HTTP/1.1 200 OK\r\n\r\n",
        )

    page = fetch_page("example.com", exchange=exchange)
    assert calls == [True, False]
    assert page.status is None
    assert page.cert is not None and page.cert.present
    assert page.cert.trusted is True
    assert page.cert.not_after is not None
    assert page.cert.not_after.year == 2021


def test_txt_chunks_are_joined_without_a_live_resolver():
    class Record:
        strings = [b"v=spf1 ", b"-all"]

    class Response:
        answer = []

        def rcode(self):
            return 0

    class Answer:
        def __init__(self):
            self.response = Response()
            self.rrset = object()

        def __iter__(self):
            return iter([Record()])

    class Resolver:
        def use_edns(self, *args, **kwargs):
            return None

        def resolve(self, name, rdtype, raise_on_no_answer=False):
            assert name == "example.com"
            assert rdtype == "TXT"
            return Answer()

    found = query_dns("example.com", "TXT", resolver=Resolver())
    assert found.rcode == "NOERROR"
    assert found.texts == ["v=spf1 -all"]


def test_rdap_parser_is_used_and_http_404_is_a_lookup_failure():
    body = (
        b'{"events":[{"eventAction":"expiration","eventDate":"2027-01-15T00:00:00Z"}],'
        b'"status":["active"],"entities":[{"roles":["registrar"],"vcardArray":["vcard",'
        b'[["fn",{},"text","Example Registrar"],["email",{},"text","hidden@example"]]]}]}'
    )
    bootstrap = (
        b'{"services":[[["com","net"],["https://rdap.registry.example/com/v1/"]],'
        b'[["org"],["https://rdap.other.example/"]]]}'
    )

    class Response:
        def __init__(self, payload=None):
            self._body = body if payload is None else payload

        def geturl(self):
            return "https://rdap.example/domain/example.com"

        def read(self, limit):
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class Opener:
        def open(self, request, timeout):
            assert request.get_method() == "GET"
            if request.full_url == "https://data.iana.org/rdap/dns.json":
                return Response(bootstrap)
            assert request.full_url == "https://rdap.registry.example/com/v1/domain/example.com"
            return Response()

    snapshot = lookup_rdap("example.com", opener=Opener())
    assert snapshot.registrar == "Example Registrar"
    assert snapshot.expiration is not None
    assert snapshot.expiration.year == 2027
    assert snapshot.source_url == "https://rdap.example/domain/example.com"
    assert "hidden@example" not in snapshot.model_dump_json()
    found, diagnostics = check_rdap(snapshot, datetime(2026, 1, 1, tzinfo=UTC))
    assert diagnostics == []
    assert [item.id for item in found] == ["CASTALIA-RDAP-OK"]

    class Missing(Opener):
        def __init__(self):
            self.seen: list[str] = []

        def open(self, request, timeout):
            self.seen.append(request.full_url)
            if request.full_url == "https://data.iana.org/rdap/dns.json":
                return Response(bootstrap)
            raise urllib.error.HTTPError(request.full_url, 404, "missing", hdrs=None, fp=None)

    missing = Missing()
    empty = lookup_rdap("example.com", opener=missing)
    assert missing.seen == [
        "https://data.iana.org/rdap/dns.json",
        "https://rdap.registry.example/com/v1/domain/example.com",
    ]
    assert empty.expiration is None
    assert empty.source_url == "https://rdap.registry.example/com/v1/domain/example.com"
    assert empty.error is not None
    assert "HTTP 404" in empty.error
    assert "not graded" in empty.error
    found, diagnostics = check_rdap(empty, datetime(2026, 1, 1, tzinfo=UTC))
    assert found == []
    assert diagnostics == [empty.error]


def test_rdap_bootstrap_picks_the_tld_registry():
    bootstrap = {
        "services": [
            [["com", "net"], ["http://insecure.example/", "https://rdap.verisign.example/com/v1/"]],
            [["ai"], ["https://rdap.ai.example/rdap"]],
            [["uk"], ["https://rdap.uk.example/"]],
            [["co.uk"], ["https://rdap.uk.example/co/"]],
            [["zz"], ["http://insecure-only.example/"]],
        ]
    }
    assert rdap_base_for("example.com", bootstrap) == "https://rdap.verisign.example/com/v1/"
    assert rdap_base_for("example.net", bootstrap) == "https://rdap.verisign.example/com/v1/"
    assert rdap_base_for("shop.example.ai", bootstrap) == "https://rdap.ai.example/rdap/"
    assert rdap_base_for("shop.example.co.uk", bootstrap) == "https://rdap.uk.example/co/"
    assert rdap_base_for("example.uk", bootstrap) == "https://rdap.uk.example/"
    assert rdap_base_for("example.zz", bootstrap) is None


_BOOTSTRAP = (
    b'{"services":[[["zz"],["http://rdap.example/rdap/"]],'
    b'[["com"],["https://rdap.registry.example/com/v1/"]]]}'
)
_DOMAIN = (
    b'{"objectClassName":"domain","ldhName":"example.com",'
    b'"events":[{"eventAction":"expiration","eventDate":"2028-02-24T20:54:53Z"}]}'
)
_ERROR_DOC = b'{"errorCode":404,"title":"Not Found","description":["Domain not found"]}'


class _Body:
    def __init__(self, payload: bytes, url: str):
        self._body = payload
        self._url = url

    def geturl(self):
        return self._url

    def read(self, limit):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_registry_error_document_is_a_lookup_failure():
    seen: list[str] = []

    class Opener:
        def open(self, request, timeout):
            seen.append(request.full_url)
            if request.full_url == "https://data.iana.org/rdap/dns.json":
                return _Body(_BOOTSTRAP, request.full_url)
            return _Body(_ERROR_DOC, "https://rdap.registry.example/com/v1/domain/example.com")

    snapshot = lookup_rdap("example.com", opener=Opener())
    assert seen == [
        "https://data.iana.org/rdap/dns.json",
        "https://rdap.registry.example/com/v1/domain/example.com",
    ]
    assert "rdap.iana.org" not in "".join(seen)
    assert snapshot.expiration is None
    assert snapshot.source_url == "https://rdap.registry.example/com/v1/domain/example.com"
    assert snapshot.error is not None
    assert "error (404)" in snapshot.error
    found, diagnostics = check_rdap(snapshot, datetime(2026, 12, 2, tzinfo=UTC))
    assert found == []
    assert diagnostics == [snapshot.error]


def test_a_record_with_no_expiration_event_is_still_reported():
    class Opener:
        def open(self, request, timeout):
            if request.full_url == "https://data.iana.org/rdap/dns.json":
                return _Body(_BOOTSTRAP, request.full_url)
            return _Body(b'{"objectClassName":"domain","ldhName":"example.com"}', request.full_url)

    snapshot = lookup_rdap("example.com", opener=Opener())
    assert snapshot.error is None
    assert snapshot.expiration is None
    assert snapshot.source_url == "https://rdap.registry.example/com/v1/domain/example.com"
    found, diagnostics = check_rdap(snapshot, datetime(2026, 12, 2, tzinfo=UTC))
    assert diagnostics == []
    assert [item.id for item in found] == ["CASTALIA-RDAP-005"]
    assert snapshot.source_url in found[0].evidence[-1]


@pytest.mark.parametrize("failure", ["http-404", "offline", "not-json", "http-only", "unknown-tld"])
def test_bootstrap_failure_falls_back_and_is_not_a_missing_date(failure):
    seen: list[str] = []
    fallback = "https://rdap.iana.org/domain/example.com"
    if failure == "http-only":
        fallback = "https://rdap.iana.org/domain/example.zz"
    if failure == "unknown-tld":
        fallback = "https://rdap.iana.org/domain/example.example"

    class Opener:
        def open(self, request, timeout):
            seen.append(request.full_url)
            if failure == "http-404":
                raise urllib.error.HTTPError(request.full_url, 404, "missing", hdrs=None, fp=None)
            if failure == "offline":
                raise urllib.error.URLError("offline")
            if failure == "not-json":
                return _Body(b"<!doctype html>", request.full_url)
            if request.full_url == "https://data.iana.org/rdap/dns.json":
                return _Body(_BOOTSTRAP, request.full_url)
            raise urllib.error.HTTPError(request.full_url, 404, "missing", hdrs=None, fp=None)

    domain = "example.com"
    if failure == "http-only":
        domain = "example.zz"
    if failure == "unknown-tld":
        domain = "example.example"
    snapshot = lookup_rdap(domain, opener=Opener())
    assert seen[0] == "https://data.iana.org/rdap/dns.json"
    assert seen[-1] == fallback
    assert snapshot.expiration is None
    assert snapshot.source_url == fallback
    assert snapshot.error is not None
    assert "not graded" in snapshot.error
    assert fallback in snapshot.error
    found, diagnostics = check_rdap(snapshot, datetime(2026, 12, 2, tzinfo=UTC))
    assert found == []
    assert diagnostics == [snapshot.error]


def test_fallback_success_cites_the_url_that_answered():
    seen: list[str] = []
    answered = "https://rdap.iana.org/domain/example.zz"

    class Opener:
        def open(self, request, timeout):
            seen.append(request.full_url)
            if request.full_url == "https://data.iana.org/rdap/dns.json":
                return _Body(_BOOTSTRAP, request.full_url)
            assert request.full_url == answered
            return _Body(_DOMAIN, answered)

    snapshot = lookup_rdap("example.zz", opener=Opener())
    assert seen == ["https://data.iana.org/rdap/dns.json", answered]
    assert snapshot.error is None
    assert snapshot.source_url == answered
    assert snapshot.expiration is not None
    assert snapshot.expiration.isoformat().startswith("2028-02-24")
    found, diagnostics = check_rdap(snapshot, datetime(2026, 12, 2, tzinfo=UTC))
    assert diagnostics == []
    assert [item.id for item in found] == ["CASTALIA-RDAP-OK"]
    assert any("2028-02-24" in line for line in found[0].evidence)
    assert any(answered in line for line in found[0].evidence)


@pytest.mark.parametrize(
    ("rcode", "data", "expected"),
    [
        ("NOERROR", ["a.gtld-servers.net."], True),
        ("NOERROR", [], False),
        ("NOANSWER", [], False),
        ("NXDOMAIN", [], False),
        ("SERVFAIL", [], False),
        ("TIMEOUT", [], False),
        ("REFUSED", [], False),
    ],
)
def test_resolver_health_follows_the_tld_ns_probe(monkeypatch, rcode, data, expected):
    def fake_query(name, rdtype, *, resolver=None):
        assert (name, rdtype) == ("com.", "NS")
        return DnsAnswer(name=name, rdtype=rdtype, rcode=rcode, data=list(data))

    monkeypatch.setattr("castalia.clients.query_dns", fake_query)
    assert DnsLive().healthy("example.com") is expected


def test_the_probe_uses_the_top_level_domain(monkeypatch):
    seen = []

    def fake_query(name, rdtype, *, resolver=None):
        seen.append((name, rdtype))
        return DnsAnswer(name=name, rdtype=rdtype, rcode="NOERROR", data=["ns.example."])

    monkeypatch.setattr("castalia.clients.query_dns", fake_query)
    assert DnsLive().healthy("www.example.co.uk") is True
    assert seen == [("uk.", "NS")]


def test_resolver_exceptions_count_as_unhealthy(monkeypatch):
    import dns.exception

    current = {}

    def boom(name, rdtype, *, resolver=None):
        raise current["exc"]

    monkeypatch.setattr("castalia.clients.query_dns", boom)
    for exc in (dns.exception.DNSException("filtered"), OSError("network down")):
        current["exc"] = exc
        assert DnsLive().healthy("example.com") is False
