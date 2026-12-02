"""Turn whatever the user typed into one public domain name."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from castalia.models import Target

_HOST = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_LOCAL_SUFFIXES = {
    "local",
    "localhost",
    "internal",
    "invalid",
    "home",
    "arpa",
    "alt",
    "lan",
    "localdomain",
}


class DomainError(ValueError):
    """The input is not a public domain Castalia will check."""


def normalize_domain(raw: str) -> Target:
    """Accept a bare domain or a pasted homepage URL. Reject addresses and local names."""
    original = raw.strip()
    if not original:
        raise DomainError("Pass a domain name, for example yourdomain.com.")

    text = original
    note = None
    if "://" in text or text.startswith("//"):
        parsed = urlparse(text if "://" in text else f"https:{text}")
        if parsed.username or parsed.password:
            raise DomainError("Pass the domain without a username or password.")
        if parsed.port is not None:
            raise DomainError(
                "Pass the domain without a port. Castalia uses DNS, HTTPS on port 443, and RDAP."
            )
        if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
            note = (
                "The path and query were ignored. Castalia checks the domain and requests only the homepage."
            )
        host = parsed.hostname
        if not host:
            raise DomainError("That does not look like a domain name.")
        text = host

    if any(character.isspace() for character in text):
        raise DomainError("Pass one domain, without spaces.")

    text = text.strip(".").lower()
    try:
        ascii_domain = text.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise DomainError("That domain name could not be encoded.") from exc

    if _is_ip(ascii_domain):
        raise DomainError("Pass a domain name. Castalia does not check IP addresses.")
    if _is_local(ascii_domain):
        raise DomainError(
            "Castalia checks a public domain you are allowed to look at. This name is for local use."
        )
    if not _HOST.fullmatch(ascii_domain):
        raise DomainError("That does not look like a domain name, for example yourdomain.com.")
    return Target(original=original, domain=text, ascii_domain=ascii_domain, note=note)


def validate_selector(selector: str) -> str:
    """DKIM selectors are a single DNS label. Castalia does not guess them."""
    text = selector.strip().lower().strip(".")
    if not text or len(text) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?", text):
        raise DomainError(
            f"DKIM selector {selector!r} is not a single DNS label. "
            "Pass the selector your email host documents, for example google or selector1."
        )
    return text


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    return True


def _is_local(ascii_domain: str) -> bool:
    if ascii_domain in {"localhost", "localhost.localdomain"}:
        return True
    if ascii_domain.endswith(".home.arpa"):
        return True
    return ascii_domain.split(".")[-1] in _LOCAL_SUFFIXES
