from pathlib import Path

from castalia.catalog import CATALOG
from castalia.report import render
from tests.support import neglected_report

ROOT = Path(__file__).resolve().parents[1]


def test_readme_names_every_problem_id():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    missing = [item.id for item in CATALOG.values() if item.kind != "pass" and item.id not in readme]
    assert missing == []


def test_sample_report_matches_the_fixture():
    report = neglected_report()
    html = (ROOT / "examples" / "sample-report.html").read_text(encoding="utf-8")
    payload = (ROOT / "examples" / "sample-report.json").read_text(encoding="utf-8")
    assert html == render(report, "html")
    assert payload == render(report, "json")
    assert "northwind-bakery.example" in html
    assert "<script" not in html.lower()
