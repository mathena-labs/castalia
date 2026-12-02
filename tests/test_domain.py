import pytest
from castalia.domain import DomainError, normalize_domain, validate_selector


def test_bare_domain_is_lowercased_and_stripped():
    target = normalize_domain("Example.COM.")
    assert target.domain == "example.com"
    assert target.ascii_domain == "example.com"
    assert target.note is None


def test_pasted_url_keeps_the_host_and_notes_the_path():
    target = normalize_domain("https://www.Example.com/menu?table=4")
    assert target.domain == "www.example.com"
    assert target.ascii_domain == "www.example.com"
    assert target.note is not None
    assert "homepage" in target.note


def test_idna_is_encoded_for_lookups():
    target = normalize_domain("bücher.example")
    assert target.domain == "bücher.example"
    assert target.ascii_domain == "xn--bcher-kva.example"


@pytest.mark.parametrize(
    "value",
    ["", "   ", "localhost", "printer.local", "db.internal", "nas.home.arpa", "127.0.0.1", "::1", "not a domain", "https://example.com:8443/"],
)
def test_rejects_local_names_addresses_and_ports(value):
    with pytest.raises(DomainError):
        normalize_domain(value)


def test_selector_is_one_label():
    assert validate_selector("Google") == "google"
    assert validate_selector("selector1") == "selector1"
    with pytest.raises(DomainError):
        validate_selector("selector 1")
    with pytest.raises(DomainError):
        validate_selector("a/b")
