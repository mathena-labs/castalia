"""Report renderers."""

from __future__ import annotations

from castalia.models import Report
from castalia.report.html import render_html
from castalia.report.json_report import render_json
from castalia.report.pretty import render_pretty


def render(report: Report, output_format: str) -> str:
    kind = output_format.strip().lower()
    if kind == "pretty":
        return render_pretty(report)
    if kind == "html":
        return render_html(report)
    if kind == "json":
        return render_json(report)
    allowed = "pretty, html, json"
    raise ValueError(f"unknown format {output_format!r}; expected one of: {allowed}")
