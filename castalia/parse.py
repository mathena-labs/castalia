"""Parsers for public records. None of these functions touch the network."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from castalia.models import Certificate, RdapSnapshot

_WEAK_MARKERS = ("sha1", "md5", "md2")
_OID_NAMES = {
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10040.4.3": "dsa-with-sha1",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
}
_UNTRUSTED_CODES = {18, 19, 20, 21, 22, 23, 24, 27}
_DELETE_STATUSES = ("redemption", "pending delete", "pendingdelete")


def parse_http_message(raw: bytes) -> tuple[int | None, dict[str, str], str | None]:
    """Return status, lowercase headers, and Location from one response head."""
    text = raw.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", errors="replace")
    lines = text.split("\r\n")
    status = None
    if lines and lines[0].upper().startswith("HTTP/"):
        parts = lines[0].split()
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        key = name.strip().lower()
        if not key or key in headers:
            continue
        headers[key] = value.strip()
    return status, headers, headers.get("location")


def redirect_kind(domain: str, location: str | None) -> str | None:
    """Classify a Location as http, offsite, or same-host. Relative URLs stay on the host."""
    if not location:
        return None
    if location.startswith("/") or location.startswith("?") or location.startswith("#"):
        return "same-host"
    parsed = urlparse(location)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    domain = domain.lower().rstrip(".")
    if scheme == "http":
        return "http"
    if scheme == "https":
        if host and host != domain:
            return "offsite"
        return "same-host"
    if scheme == "" and host == "":
        return "same-host"
    if host and host != domain:
        return "offsite"
    return "same-host"


def parse_cert_time(value: str) -> datetime:
    parsed = datetime.strptime(value, "%b %d %H:%M:%S %Y %Z")
    return parsed.replace(tzinfo=UTC)


def certificate_from_peer(
    peer: dict[str, Any] | None,
    *,
    der: bytes | None,
    trusted: bool,
    self_signed_hint: bool,
    hostname_ok: bool,
    tls_version: str | None,
) -> Certificate:
    if not peer:
        return Certificate(present=False, tls_version=tls_version)
    subject = _format_name(peer.get("subject"))
    issuer = _format_name(peer.get("issuer"))
    sans = [value for kind, value in peer.get("subjectAltName", ()) if kind == "DNS"]
    not_before = _maybe_time(peer.get("notBefore"))
    not_after = _maybe_time(peer.get("notAfter"))
    self_signed = self_signed_hint or peer.get("subject") == peer.get("issuer")
    return Certificate(
        present=True,
        trusted=trusted,
        self_signed=self_signed,
        hostname_ok=hostname_ok,
        not_before=not_before,
        not_after=not_after,
        signature_algorithm=signature_name(der),
        subject=subject,
        issuer=issuer,
        sans=sans,
        tls_version=tls_version,
    )


def hostname_matches(domain: str, sans: list[str], common_name: str | None) -> bool:
    """Match a DNS name, including a single-label wildcard and an IDNA form of the same name."""
    domain = domain.lower().rstrip(".")
    candidates = [item.lower().rstrip(".") for item in sans]
    if not candidates and common_name:
        candidates = [common_name.lower().rstrip(".")]
    candidates = _with_idna(candidates)
    domain_forms = _with_idna([domain])
    for name in candidates:
        if name in domain_forms:
            return True
    for name in candidates:
        if name == domain:
            return True
        if not name.startswith("*."):
            continue
        suffix = name[2:]
        prefix, dot, rest = domain.partition(".")
        if dot and rest == suffix and prefix and "." not in prefix:
            return True
    return False


def _with_idna(names: list[str]) -> list[str]:
    forms: list[str] = []
    for name in names:
        forms.append(name)
        if "*" in name:
            continue
        try:
            encoded = name.encode("idna").decode("ascii")
        except UnicodeError:
            continue
        if encoded not in forms:
            forms.append(encoded)
    return forms


def common_name(name_tuple: Any) -> str | None:
    for group in name_tuple or ():
        for key, value in group:
            if str(key).lower() == "commonname":
                return str(value)
    return None


def trust_from_verify_error(verify_code: int | None, message: str) -> tuple[bool, bool]:
    """Return (trusted, self_signed_hint) from an SSL verification failure.

    Expiry and hostname mismatch leave trust alone so the report can name the real problem.
    """
    text = message.lower()
    self_signed = verify_code in {18, 19} or "self-signed" in text or "self signed" in text
    if verify_code in _UNTRUSTED_CODES or self_signed or "unable to get local issuer" in text:
        return False, self_signed
    if verify_code in {9, 10, 62}:
        return True, False
    if "expired" in text or "hostname" in text or "not yet valid" in text:
        return True, False
    return False, self_signed


def signature_name(der: bytes | None) -> str:
    oid = signature_oid(der) if der else None
    if oid is None:
        return "unknown"
    return _OID_NAMES.get(oid, oid)


def is_weak_signature(name: str) -> bool:
    text = name.lower().replace("-", "")
    if text in {"unknown", ""}:
        return False
    return any(marker in text for marker in _WEAK_MARKERS)


def signature_oid(der: bytes | None) -> str | None:
    """Read the signature AlgorithmIdentifier OID from a DER certificate."""
    if not der:
        return None
    try:
        tag, value, _ = _read_tlv(der, 0)
        if tag != 0x30:
            return None
        _, _, index = _read_tlv(value, 0)
        tag, algorithm, _ = _read_tlv(value, index)
        if tag != 0x30:
            return None
        tag, oid, _ = _read_tlv(algorithm, 0)
        if tag != 0x06:
            return None
        return _decode_oid(oid)
    except (IndexError, ValueError):
        return None


def rdap_failure(source_url: str | None, reason: str) -> RdapSnapshot:
    """A registration lookup that answered with an error, or did not answer."""
    cited = source_url or "the registration service"
    return RdapSnapshot(
        source_url=source_url,
        error=f"{reason} Source: {cited}. Domain expiry was not graded.",
    )


def parse_rdap_payload(body: bytes, source_url: str | None) -> RdapSnapshot:
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return rdap_failure(source_url, "The registration service did not return JSON.")
    if not isinstance(payload, dict):
        return rdap_failure(source_url, "The registration service returned an unexpected document.")
    error_code = payload.get("errorCode")
    if error_code is not None and str(payload.get("objectClassName", "")).lower() != "domain":
        return rdap_failure(source_url, f"The registration service returned an error ({error_code}).")
    expiration = None
    for event in payload.get("events") or []:
        if not isinstance(event, dict):
            continue
        if str(event.get("eventAction", "")).lower() == "expiration":
            expiration = parse_rdap_time(event.get("eventDate"))
            break
    statuses = [str(item) for item in payload.get("status") or [] if isinstance(item, str)]
    return RdapSnapshot(
        source_url=source_url,
        registrar=_registrar_name(payload.get("entities") or []),
        expiration=expiration,
        statuses=statuses,
        error=None,
    )


def parse_rdap_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    text = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def deletion_status(statuses: list[str]) -> str | None:
    for status in statuses:
        compact = status.lower().replace("_", " ")
        for marker in _DELETE_STATUSES:
            if marker in compact:
                return status
    return None


def spf_records(texts: list[str]) -> list[str]:
    return [text.strip() for text in texts if text.strip().lower().startswith("v=spf1")]


def dmarc_records(texts: list[str]) -> list[str]:
    return [text.strip() for text in texts if text.strip().lower().startswith("v=dmarc1")]


def tag_map(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        tags[key.strip().lower()] = value.strip()
    return tags


def all_qualifier(record: str) -> str | None:
    for term in record.split()[1:]:
        body = term[1:] if term[:1] in "+-~?" else term
        if body.lower() == "all":
            return term[:1] if term[:1] in "+-~?" else "+"
    return None


def lookup_terms(record: str) -> list[str]:
    found: list[str] = []
    for term in record.split()[1:]:
        body = term[1:] if term[:1] in "+-~?" else term
        name = body.split(":", 1)[0].split("=", 1)[0].lower()
        if name in {"include", "a", "mx", "ptr", "exists", "redirect"}:
            found.append(term)
    return found


def dkim_key_state(record: str) -> str:
    """Return missing, revoked, testing, or ok."""
    tags = tag_map(record)
    public = tags.get("p")
    if public is None:
        return "missing"
    if public.strip() == "":
        return "revoked"
    if tags.get("t", "").lower() == "y":
        return "testing"
    return "ok"


def hsts_max_age(value: str) -> int | None:
    for part in value.split(";"):
        item = part.strip()
        if item.lower().startswith("max-age="):
            raw = item.split("=", 1)[1].strip().strip('"')
            if raw.isdigit() or (raw.startswith("-") and raw[1:].isdigit()):
                return int(raw)
            return None
    return None


def frame_protected(headers: dict[str, str]) -> bool:
    framing = headers.get("x-frame-options", "").split(",")[0].strip().lower()
    if framing in {"deny", "sameorigin"}:
        return True
    policy = headers.get("content-security-policy", "").lower()
    return "frame-ancestors" in policy


def _registrar_name(entities: Any) -> str | None:
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = [str(role).lower() for role in entity.get("roles") or []]
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and str(item[0]).lower() == "fn":
                    name = str(item[3]).strip()
                    if name:
                        return name
    return None


def _format_name(name_tuple: Any) -> str:
    parts: list[str] = []
    for group in name_tuple or ():
        for key, value in group:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def _maybe_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return parse_cert_time(value)
    except ValueError:
        return None


def _read_len(data: bytes, index: int) -> tuple[int, int]:
    first = data[index]
    index += 1
    if first < 0x80:
        return first, index
    count = first & 0x7F
    if count == 0 or count > 4:
        raise ValueError("unsupported DER length")
    length = int.from_bytes(data[index : index + count], "big")
    return length, index + count


def _read_tlv(data: bytes, index: int) -> tuple[int, bytes, int]:
    tag = data[index]
    length, index = _read_len(data, index + 1)
    end = index + length
    if end > len(data):
        raise ValueError("DER value overruns buffer")
    return tag, data[index:end], end


_NAME_OIDS = {
    "2.5.4.3": "commonName",
    "2.5.4.6": "countryName",
    "2.5.4.7": "localityName",
    "2.5.4.8": "stateOrProvinceName",
    "2.5.4.10": "organizationName",
    "2.5.4.11": "organizationalUnitName",
}
_SAN_OID = "2.5.29.17"


def peer_from_der(der: bytes | None) -> dict[str, Any] | None:
    """Build the same dictionary shape ssl.getpeercert() uses, from a DER certificate.

    Used when the handshake is not verified, because getpeercert() then returns an empty dict.
    """
    if not der:
        return None
    try:
        tag, certificate, _ = _read_tlv(der, 0)
        if tag != 0x30:
            return None
        tag, tbs, _ = _read_tlv(certificate, 0)
        if tag != 0x30:
            return None
        index = 0
        if tbs[index] == 0xA0:
            _, _, index = _read_tlv(tbs, index)
        _, _, index = _read_tlv(tbs, index)
        _, _, index = _read_tlv(tbs, index)
        _, issuer_value, index = _read_tlv(tbs, index)
        _, validity, index = _read_tlv(tbs, index)
        not_before, not_after = _parse_validity(validity)
        _, subject_value, index = _read_tlv(tbs, index)
        _, _, index = _read_tlv(tbs, index)
        sans: list[str] = []
        while index < len(tbs):
            ext_tag, ext_value, index = _read_tlv(tbs, index)
            if ext_tag == 0xA3:
                sans = _parse_san(ext_value)
        return {
            "subject": _parse_name(subject_value),
            "issuer": _parse_name(issuer_value),
            "notBefore": _format_ssl_time(not_before),
            "notAfter": _format_ssl_time(not_after),
            "subjectAltName": tuple(("DNS", name) for name in sans),
        }
    except (IndexError, ValueError):
        return None


def _parse_validity(data: bytes) -> tuple[datetime, datetime]:
    tag, first, index = _read_tlv(data, 0)
    tag_after, second, _ = _read_tlv(data, index)
    return _parse_x509_time(tag, first), _parse_x509_time(tag_after, second)


def _parse_x509_time(tag: int, value: bytes) -> datetime:
    text = value.decode("ascii")
    if tag == 0x17:
        parsed = datetime.strptime(text, "%y%m%d%H%M%SZ")
        year = parsed.year
        if year >= 2050:
            parsed = parsed.replace(year=year - 100)
    elif tag == 0x18:
        parsed = datetime.strptime(text, "%Y%m%d%H%M%SZ")
    else:
        raise ValueError("unsupported certificate time")
    return parsed.replace(tzinfo=UTC)


def _format_ssl_time(value: datetime) -> str:
    return value.strftime("%b %d %H:%M:%S %Y GMT")


def _parse_name(data: bytes) -> tuple[tuple[tuple[str, str], ...], ...]:
    rdns = []
    index = 0
    while index < len(data):
        _, rdn, index = _read_tlv(data, index)
        attrs: list[tuple[str, str]] = []
        cursor = 0
        while cursor < len(rdn):
            _, attr, cursor = _read_tlv(rdn, cursor)
            _, oid, next_index = _read_tlv(attr, 0)
            tag, raw, _ = _read_tlv(attr, next_index)
            key = _NAME_OIDS.get(_decode_oid(oid), _decode_oid(oid))
            attrs.append((key, _decode_directory_string(tag, raw)))
        rdns.append(tuple(attrs))
    return tuple(rdns)


def _decode_directory_string(tag: int, value: bytes) -> str:
    if tag in {0x0C, 0x13, 0x16, 0x14}:
        return value.decode("utf-8", "replace")
    if tag == 0x1E:
        return value.decode("utf-16-be", "replace")
    return value.decode("utf-8", "replace")


def _parse_san(explicit_value: bytes) -> list[str]:
    _, extensions, _ = _read_tlv(explicit_value, 0)
    index = 0
    names: list[str] = []
    while index < len(extensions):
        _, extension, index = _read_tlv(extensions, index)
        _, oid, cursor = _read_tlv(extension, 0)
        if _decode_oid(oid) != _SAN_OID:
            continue
        if extension[cursor] == 0x01:
            _, _, cursor = _read_tlv(extension, cursor)
        _, octet, _ = _read_tlv(extension, cursor)
        _, general_names, _ = _read_tlv(octet, 0)
        name_index = 0
        while name_index < len(general_names):
            name_tag = general_names[name_index]
            _, name_value, name_index = _read_tlv(general_names, name_index)
            if name_tag == 0x82:
                names.append(name_value.decode("ascii", "replace"))
    return names


def _decode_oid(value: bytes) -> str:
    if not value:
        raise ValueError("empty OID")
    first = value[0]
    numbers = [str(first // 40), str(first % 40)]
    current = 0
    for octet in value[1:]:
        current = (current << 7) | (octet & 0x7F)
        if octet & 0x80 == 0:
            numbers.append(str(current))
            current = 0
    if value[-1] & 0x80:
        raise ValueError("truncated OID")
    return ".".join(numbers)
