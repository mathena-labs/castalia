"""Live collectors. DNS, one homepage request, and one RDAP lookup.

Tests inject records into the check functions and do not need this module.
"""

from __future__ import annotations

import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from castalia.models import Certificate, DnsAnswer, PageFetch, RdapSnapshot
from castalia.parse import (
    certificate_from_peer,
    common_name,
    hostname_matches,
    parse_http_message,
    parse_rdap_payload,
    peer_from_der,
    trust_from_verify_error,
)

USER_AGENT = "Castalia/0.1 (passive posture check; +https://github.com/mathena-labs/castalia)"
HTTP_TIMEOUT = 10.0
DNS_LIFETIME = 8.0
RDAP_TIMEOUT = 15
MAX_HEADER_BYTES = 65_536
MAX_RDAP_BYTES = 1_000_000


def build_request(host: str) -> bytes:
    """One ordinary GET of the homepage. The path is always /."""
    lines = [
        "GET / HTTP/1.1",
        f"Host: {host}",
        f"User-Agent: {USER_AGENT}",
        "Accept: text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
        "Accept-Encoding: identity",
        "Connection: close",
        "",
        "",
    ]
    return "\r\n".join(lines).encode("ascii")


def read_header_bytes(reader: Any, limit: int = MAX_HEADER_BYTES) -> bytes:
    """Read until the header block ends. The body is not kept."""
    buffer = b""
    while b"\r\n\r\n" not in buffer and len(buffer) < limit:
        chunk = reader.recv(4096)
        if not chunk:
            break
        buffer += chunk
    if b"\r\n\r\n" in buffer:
        return buffer.split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n"
    return buffer


@dataclass
class ExchangeResult:
    peer: dict[str, Any] | None
    der: bytes | None
    tls_version: str | None
    headers: bytes | None


def query_dns(name: str, rdtype: str, *, resolver: Any | None = None) -> DnsAnswer:
    import dns.exception
    import dns.flags
    import dns.rcode
    import dns.rdatatype
    import dns.resolver

    active = resolver or dns.resolver.Resolver()
    active.lifetime = DNS_LIFETIME
    active.timeout = 4.0
    try:
        active.use_edns(0, dns.flags.DO, 1232)
    except dns.exception.DNSException:
        pass
    kind = rdtype.upper()
    try:
        answer = active.resolve(name, kind, raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN:
        return DnsAnswer(name=name, rdtype=kind, rcode="NXDOMAIN")
    except dns.resolver.NoNameservers:
        return DnsAnswer(name=name, rdtype=kind, rcode="SERVFAIL")
    except dns.resolver.NoResolverConfiguration:
        return DnsAnswer(name=name, rdtype=kind, rcode="SERVFAIL")
    except dns.exception.Timeout:
        return DnsAnswer(name=name, rdtype=kind, rcode="TIMEOUT")

    has_rrsig = any(rrset.rdtype == dns.rdatatype.RRSIG for rrset in answer.response.answer)
    if answer.rrset is None:
        return DnsAnswer(name=name, rdtype=kind, rcode="NOANSWER", has_rrsig=has_rrsig)
    texts: list[str] = []
    data: list[str] = []
    if kind == "TXT":
        for record in answer:
            chunks = [
                piece.decode("utf-8", "replace") if isinstance(piece, bytes) else str(piece)
                for piece in record.strings
            ]
            texts.append("".join(chunks))
    else:
        data.extend(record.to_text() for record in answer)
    code = dns.rcode.to_text(answer.response.rcode())
    return DnsAnswer(
        name=name,
        rdtype=kind,
        rcode="NOERROR" if code == "NOERROR" else code,
        texts=texts,
        data=data,
        has_rrsig=has_rrsig,
    )


def _exchange(
    host: str,
    *,
    verify: bool,
    connect: Any = socket.create_connection,
    context_factory: Any = ssl.create_default_context,
) -> ExchangeResult:
    context = context_factory()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    raw = connect((host, 443), HTTP_TIMEOUT)
    try:
        tls = context.wrap_socket(raw, server_hostname=host)
    except ssl.SSLCertVerificationError:
        raw.close()
        raise
    except ssl.SSLError as exc:
        raw.close()
        raise OSError(exc.__class__.__name__) from exc
    try:
        peer = tls.getpeercert()
        der = tls.getpeercert(binary_form=True)
        version = tls.version()
        headers = None
        if verify:
            tls.sendall(build_request(host))
            headers = read_header_bytes(tls)
        return ExchangeResult(
            peer=peer if isinstance(peer, dict) and peer else None,
            der=der,
            tls_version=version,
            headers=headers,
        )
    finally:
        tls.close()


def fetch_page(domain: str, *, exchange: Any = _exchange) -> PageFetch:
    """Open port 443 once for a verified GET. A failed trust check gets one more handshake and no GET."""
    url = f"https://{domain}/"
    try:
        result = exchange(domain, verify=True)
    except ssl.SSLCertVerificationError as exc:
        try:
            result = exchange(domain, verify=False)
        except OSError:
            return PageFetch(requested_url=url, error="HTTPS connection failed before a certificate could be read.")
        cert = _certificate(result, domain, trusted_override=False, error=exc)
        return PageFetch(requested_url=url, cert=cert, error=_short(exc))
    except OSError:
        return PageFetch(requested_url=url, error="HTTPS connection failed.")
    cert = _certificate(result, domain, trusted_override=True, error=None)
    if not cert.present:
        return PageFetch(requested_url=url, cert=cert, error="The server did not present a readable certificate.")
    if not result.headers:
        return PageFetch(requested_url=url, cert=cert, error="The server sent no HTTP response.")
    status, headers, location = parse_http_message(result.headers)
    return PageFetch(
        requested_url=url,
        status=status,
        headers=headers,
        location=location,
        cert=cert,
    )


def lookup_rdap(domain: str, *, opener: Any | None = None) -> RdapSnapshot:
    url = f"https://rdap.iana.org/domain/{domain}"
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json, application/json"},
        method="GET",
    )
    active = opener or urllib.request.build_opener(_RdapRedirect())
    try:
        with active.open(request, timeout=RDAP_TIMEOUT) as response:
            final = response.geturl()
            body = response.read(MAX_RDAP_BYTES + 1)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return RdapSnapshot(source_url=url)
        return RdapSnapshot(
            source_url=url,
            error=f"The registration service returned HTTP {exc.code}. Domain expiry was not graded.",
        )
    except (urllib.error.URLError, TimeoutError, OSError):
        return RdapSnapshot(
            source_url=url,
            error="The registration lookup did not answer. Domain expiry was not graded.",
        )
    if len(body) > MAX_RDAP_BYTES:
        return RdapSnapshot(
            source_url=url,
            error="The registration record was unexpectedly large. Domain expiry was not graded.",
        )
    return parse_rdap_payload(body, final)


class _RdapRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 4

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlparse(newurl).scheme != "https":
            raise urllib.error.URLError("RDAP redirect left HTTPS")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class DnsLive:
    def lookup(self, name: str, rdtype: str) -> DnsAnswer:
        return query_dns(name, rdtype)


class PageLive:
    def fetch(self, domain: str) -> PageFetch:
        return fetch_page(domain)


class RdapLive:
    def lookup(self, domain: str) -> RdapSnapshot:
        return lookup_rdap(domain)


def _certificate(
    result: ExchangeResult,
    domain: str,
    *,
    trusted_override: bool,
    error: ssl.SSLCertVerificationError | None,
) -> Certificate:
    peer = result.peer if result.peer and result.peer.get("notAfter") else peer_from_der(result.der)
    if not peer:
        return Certificate(present=False, tls_version=result.tls_version)
    if trusted_override:
        trusted = True
        self_signed = False
        hostname_ok = True
    else:
        trusted, self_signed = trust_from_verify_error(
            getattr(error, "verify_code", None),
            str(error or ""),
        )
        sans = [value for kind, value in peer.get("subjectAltName", ()) if kind == "DNS"]
        hostname_ok = hostname_matches(domain, sans, common_name(peer.get("subject")))
    return certificate_from_peer(
        peer,
        der=result.der,
        trusted=trusted,
        self_signed_hint=self_signed,
        hostname_ok=hostname_ok,
        tls_version=result.tls_version,
    )


def _short(exc: BaseException) -> str:
    text = " ".join(str(exc).split())
    if len(text) > 300:
        return text[:299].rstrip() + "…"
    return text
