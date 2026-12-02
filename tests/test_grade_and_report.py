from castalia.grade import grade_observations
from castalia.models import Severity
from castalia.observe import observe
from castalia.report import render
from tests.support import DOMAIN, clean_report, neglected_report


def _fail(check_id: str, severity: Severity):
    item = observe(check_id, evidence=["evidence"])
    return item.model_copy(update={"severity": severity, "status": "fail"})


def test_caps_keep_the_letter_honest():
    medium = grade_observations([_fail("CASTALIA-SPF-004", Severity.MEDIUM)], incomplete=False)
    assert medium.letter == "B"
    assert medium.score == 89

    high = grade_observations([_fail("CASTALIA-DMARC-001", Severity.HIGH)], incomplete=False)
    assert high.letter == "C"
    assert high.score == 79

    critical = grade_observations([_fail("CASTALIA-SPF-002", Severity.CRITICAL)], incomplete=False)
    assert critical.letter == "F"
    assert critical.score == 59

    lows = grade_observations([_fail("CASTALIA-CAA-001", Severity.LOW) for _ in range(4)], incomplete=False)
    assert lows.letter == "A"
    assert lows.score == 96


def test_neglected_bakery_is_a_d_and_the_clean_site_is_an_a():
    report = neglected_report()
    assert report.grade.letter == "D"
    assert report.grade.score == 60
    ids = {item.id for item in report.findings()}
    assert "CASTALIA-DMARC-001" in ids
    assert "CASTALIA-TLS-003" in ids
    assert "CASTALIA-RDAP-002" in ids
    assert "CASTALIA-SPF-004" in ids
    assert any(item.id == "CASTALIA-DKIM-OK" for item in report.passes())

    clean = clean_report()
    assert clean.grade.letter == "A"
    assert clean.grade.score == 100
    assert clean.findings() == []
    assert clean.failed is False


def test_html_is_self_contained_and_escapes_evidence():
    report = neglected_report()
    report.observations[0] = report.observations[0].model_copy(
        update={"evidence": ["<script>alert(1)</script>"]}
    )
    html = render(report, "html")
    assert "<script" not in html.lower()
    assert "&lt;script&gt;" in html
    assert "Grade D" in html
    assert DOMAIN in html
    assert "What to do first" in html
    assert "https://fonts" not in html
    assert "googleapis" not in html

    pretty = render(report, "pretty")
    assert "grade D (60)" in pretty
    assert "CASTALIA-DMARC-001" in pretty
    assert "exit 0" in pretty

    payload = render(report, "json")
    assert '"letter": "D"' in payload
    assert "CASTALIA-DMARC-001" in payload


def test_fail_on_high_marks_the_report():
    report = neglected_report().model_copy(update={"fail_on": "high", "failed": True})
    assert "exit 2" in render(report, "pretty")
