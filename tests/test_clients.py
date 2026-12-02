import ssl
import urllib.error

from castalia.clients import ExchangeResult, _exchange, build_request, fetch_page, lookup_rdap, query_dns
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


def test_rdap_parser_is_used_and_http_404_is_an_empty_record():
    body = (
        b'{"events":[{"eventAction":"expiration","eventDate":"2027-01-15T00:00:00Z"}],'
        b'"status":["active"],"entities":[{"roles":["registrar"],"vcardArray":["vcard",'
        b'[["fn",{},"text","Example Registrar"],["email",{},"text","hidden@example"]]]}]}'
    )

    class Response:
        def __init__(self):
            self._body = body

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
            assert request.full_url == "https://rdap.iana.org/domain/example.com"
            return Response()

    snapshot = lookup_rdap("example.com", opener=Opener())
    assert snapshot.registrar == "Example Registrar"
    assert snapshot.expiration is not None
    assert snapshot.expiration.year == 2027
    assert "hidden@example" not in snapshot.model_dump_json()

    class Missing(Opener):
        def open(self, request, timeout):
            raise urllib.error.HTTPError(request.full_url, 404, "missing", hdrs=None, fp=None)

    empty = lookup_rdap("example.com", opener=Missing())
    assert empty.error is None
    assert empty.expiration is None
