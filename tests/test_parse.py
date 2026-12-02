import subprocess
from datetime import UTC, datetime
from pathlib import Path

from castalia.parse import hostname_matches, is_weak_signature, peer_from_der, signature_name


def test_hostname_matching_covers_wildcards_and_apex():
    assert hostname_matches("www.example.com", ["*.example.com"], None)
    assert not hostname_matches("example.com", ["*.example.com"], None)
    assert not hostname_matches("a.b.example.com", ["*.example.com"], None)
    assert hostname_matches("example.com", [], "example.com")
    assert hostname_matches("xn--bcher-kva.example", ["bücher.example"], None)
    assert not hostname_matches("www.example.com", [], "example.com")


def test_weak_signatures_are_named_and_unknown_is_left_alone():
    assert is_weak_signature("sha1WithRSAEncryption")
    assert is_weak_signature("md5WithRSAEncryption")
    assert not is_weak_signature("sha256WithRSAEncryption")
    assert not is_weak_signature("unknown")
    assert not is_weak_signature("ecdsa-with-SHA256")


def test_der_certificate_exposes_names_dates_and_signature():
    directory = Path("/tmp/castalia-cert")
    directory.mkdir(exist_ok=True)
    der_path = directory / "cert.der"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(directory / "key.pem"),
            "-outform",
            "DER",
            "-out",
            str(der_path),
            "-days",
            "30",
            "-nodes",
            "-subj",
            "/CN=example.com",
            "-addext",
            "subjectAltName=DNS:example.com,DNS:www.example.com",
        ],
        check=True,
        capture_output=True,
    )
    der = der_path.read_bytes()
    peer = peer_from_der(der)
    assert peer is not None
    names = [value for kind, value in peer["subjectAltName"] if kind == "DNS"]
    assert names == ["example.com", "www.example.com"]
    end = datetime.strptime(peer["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
    assert end > datetime.now(UTC)
    assert signature_name(der) == "sha256WithRSAEncryption"
    subject = peer["subject"]
    assert any(pair[0] == "commonName" and pair[1] == "example.com" for group in subject for pair in group)
