from datetime import UTC, datetime, timedelta

from castalia.cli import app
from tests.support import clean_clients, neglected_clients, target
from typer.testing import CliRunner

runner = CliRunner()


def test_refuses_to_run_without_authorization(monkeypatch):
    def boom():
        raise AssertionError("clients were constructed")

    monkeypatch.setattr("castalia.cli.live_clients", boom)
    result = runner.invoke(app, ["check", "example.com"])
    assert result.exit_code == 1
    assert "authorized" in result.output.lower()


def test_bad_domain_never_constructs_clients(monkeypatch):
    def boom():
        raise AssertionError("clients were constructed")

    monkeypatch.setattr("castalia.cli.live_clients", boom)
    result = runner.invoke(app, ["check", "localhost", "--i-own-this"])
    assert result.exit_code == 1
    assert "local" in result.output.lower()


def test_check_writes_html_and_json(monkeypatch, tmp_path):
    now = datetime(2026, 12, 2, tzinfo=UTC)
    dns, page, rdap = clean_clients(now)
    monkeypatch.setattr("castalia.cli.live_clients", lambda: (dns, page, rdap))
    monkeypatch.setattr("castalia.cli.clock", lambda: now)
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["check", "northwind-bakery.example", "--i-own-this", "--dkim-selector", "google"])
    assert result.exit_code == 0, result.output
    combined = result.output + (result.stderr or "")
    assert "grade A" in combined
    assert "Wrote castalia-report.html" in combined
    html = (tmp_path / "castalia-report.html").read_text(encoding="utf-8")
    assert "Grade A" in html
    assert "northwind-bakery.example" in (tmp_path / "castalia-report.json").read_text(encoding="utf-8")
    assert dns.calls
    assert page.calls == ["northwind-bakery.example"]
    assert rdap.calls == ["northwind-bakery.example"]


def test_fail_on_uses_the_grade_gate(monkeypatch):
    now = datetime.now(UTC)
    dns, page, rdap = neglected_clients()
    page.page.cert.not_after = now + timedelta(days=10)
    rdap.snapshot.expiration = now + timedelta(days=12)
    monkeypatch.setattr("castalia.cli.live_clients", lambda: (dns, page, rdap))
    result = runner.invoke(
        app,
        [
            "check",
            "northwind-bakery.example",
            "--authorized",
            "--dkim-selector",
            "google",
            "--fail-on",
            "high",
            "--no-write",
        ],
    )
    assert result.exit_code == 2
    assert "CASTALIA-DMARC-001" in result.output


def test_explain_and_list_are_offline():
    listed = runner.invoke(app, ["checks", "list"])
    assert listed.exit_code == 0
    assert "CASTALIA-DMARC-001" in listed.output
    explained = runner.invoke(app, ["explain", "castalia-dmarc-001"])
    assert explained.exit_code == 0
    assert "fake mail" in explained.output.lower()
    missing = runner.invoke(app, ["explain", "CASTALIA-NOPE"])
    assert missing.exit_code == 1
    version = runner.invoke(app, ["--version"])
    assert version.exit_code == 0
    assert "castalia 0.1.0" in version.output


def test_target_helper_matches_the_sample_domain():
    assert target().ascii_domain == "northwind-bakery.example"


def test_a_filtering_resolver_stops_the_run_instead_of_reporting_missing_records(monkeypatch):
    from castalia.clients import DnsLive
    from castalia.models import DnsAnswer

    seen = []

    def fake_query(name, rdtype, *, resolver=None):
        seen.append((name, rdtype))
        return DnsAnswer(name=name, rdtype=rdtype, rcode="NOANSWER")

    monkeypatch.setattr("castalia.clients.query_dns", fake_query)
    monkeypatch.setattr("castalia.cli.live_clients", lambda: (DnsLive(), None, None))
    result = runner.invoke(app, ["check", "example.com", "--i-own-this", "--no-write"])
    combined = f"{result.output}{result.stderr or ''}"
    assert result.exit_code == 1
    assert seen == [("com.", "NS")]
    assert "resolver" in combined
    assert "network" in combined
    assert "Grade" not in combined
    assert "CASTALIA-" not in combined


def test_a_working_resolver_probe_does_not_stop_the_run(monkeypatch):
    now = datetime(2026, 12, 2, tzinfo=UTC)
    dns, page, rdap = clean_clients(now)
    dns.healthy = lambda domain: True
    monkeypatch.setattr("castalia.cli.live_clients", lambda: (dns, page, rdap))
    monkeypatch.setattr("castalia.cli.clock", lambda: now)
    result = runner.invoke(app, ["check", "northwind-bakery.example", "--i-own-this", "--no-write"])
    assert result.exit_code == 0, result.output
    assert "grade A" in result.output
    assert dns.calls
