"""Self-contained HTML report. No remote images, fonts, or scripts."""

from __future__ import annotations

from html import escape

from castalia.models import Observation, Report

_CSS = """
:root {
  color-scheme: light;
  --ink: #1c2430;
  --muted: #5c675f;
  --paper: #f4f0e6;
  --card: #fffdf8;
  --line: #e4d9c8;
  --spring: #1d5c56;
  --spring-deep: #143f3c;
  --spring-soft: #e6f3f1;
  --crit: #8d1d2c;
  --crit-bg: #fde8ea;
  --high: #8a3e12;
  --high-bg: #fde8d4;
  --med: #6d5314;
  --med-bg: #f8efd2;
  --low: #3d4a57;
  --low-bg: #e7eef3;
  --info: #3d4a57;
  --info-bg: #eef2f4;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--paper);
  color: var(--ink);
  font-family: "Segoe UI", "Helvetica Neue", Helvetica, Arial, sans-serif;
  line-height: 1.5;
  font-size: 17px;
}
.wrap { max-width: 860px; margin: 0 auto; padding: 32px 20px 64px; }
header.top { margin-bottom: 28px; }
.brand {
  margin: 0 0 8px;
  letter-spacing: 0.16em;
  text-transform: uppercase;
  font-size: 12px;
  color: var(--spring);
  font-weight: 700;
}
h1 {
  margin: 0;
  font-family: Palatino, "Palatino Linotype", "Iowan Old Style", Georgia, serif;
  font-size: 40px;
  font-weight: 600;
  letter-spacing: -0.02em;
  line-height: 1.15;
}
.meta { margin: 8px 0 0; color: var(--muted); }
.grade {
  display: flex;
  gap: 24px;
  align-items: center;
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 18px;
  padding: 22px;
  margin: 8px 0 28px;
}
.stamp {
  flex: 0 0 auto;
  width: 112px;
  height: 112px;
  border-radius: 50%;
  display: grid;
  place-items: center;
  font-family: Palatino, Georgia, serif;
  font-size: 64px;
  color: white;
  background: var(--spring);
}
.stamp.A { background: #1d5c56; }
.stamp.B { background: #2a6f62; }
.stamp.C { background: #8a5a12; }
.stamp.D { background: #8a3e12; }
.stamp.F { background: #8d1d2c; }
.eyebrow {
  margin: 0;
  color: var(--spring-deep);
  font-weight: 700;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  font-size: 13px;
}
h2 {
  margin: 28px 0 12px;
  font-family: Palatino, Georgia, serif;
  font-size: 28px;
  font-weight: 600;
}
.lede { margin: 6px 0 0; font-size: 18px; }
.banner, .note, .skip {
  background: var(--spring-soft);
  border-radius: 12px;
  padding: 12px 14px;
  margin: 10px 0;
}
.card {
  background: var(--card);
  border: 1px solid var(--line);
  border-left: 6px solid var(--spring);
  border-radius: 14px;
  padding: 16px 16px 12px;
  margin: 12px 0;
}
.card.critical { border-left-color: var(--crit); }
.card.high { border-left-color: var(--high); }
.card.medium { border-left-color: var(--med); }
.card.low { border-left-color: var(--low); }
.card.info { border-left-color: #8aa; }
.card h3 { margin: 8px 0 6px; font-size: 20px; }
.pill {
  display: inline-block;
  border-radius: 999px;
  padding: 2px 10px;
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 0.06em;
  text-transform: uppercase;
}
.pill.critical { background: var(--crit-bg); color: var(--crit); }
.pill.high { background: var(--high-bg); color: var(--high); }
.pill.medium { background: var(--med-bg); color: var(--med); }
.pill.low { background: var(--low-bg); color: var(--low); }
.pill.info { background: var(--info-bg); color: var(--info); }
.id {
  margin: 0;
  color: var(--muted);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 13px;
}
.fix, .who { margin: 8px 0; }
.fix span, .who span { font-weight: 700; }
.evidence { margin: 8px 0 0; padding-left: 18px; color: var(--muted); }
.passes { columns: 1; padding-left: 18px; }
.passes li { margin: 4px 0; }
footer {
  margin-top: 36px;
  color: var(--muted);
  font-size: 14px;
  border-top: 1px solid var(--line);
  padding-top: 16px;
}
a { color: var(--spring-deep); }
@media print {
  body { background: white; }
  .card, .grade { break-inside: avoid; }
}
"""


def render_html(report: Report) -> str:
    grade = report.grade
    checked = f"{report.checked_at.day} {report.checked_at.strftime('%B %Y')}"
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>Castalia report for {escape(report.domain)}</title>",
        f"<style>{_CSS}</style>",
        "</head>",
        "<body>",
        '<div class="wrap">',
        "<header class=\"top\">",
        '<p class="brand">Castalia · Mathena Labs</p>',
        f"<h1>{escape(report.domain)}</h1>",
        (
            f'<p class="meta">Security posture report · {escape(checked)} · '
            "You confirmed you are authorized to check this domain.</p>"
        ),
        "</header>",
        '<section class="grade" aria-label="Grade">',
        f'<div class="stamp {escape(grade.letter)}" aria-hidden="true">{escape(grade.letter)}</div>',
        "<div>",
        (
            f'<p class="eyebrow">Grade {escape(grade.letter)} · {escape(grade.label)} · '
            f"{grade.score} out of 100</p>"
        ),
        f'<p class="lede">{escape(grade.summary)}</p>',
        "</div>",
        "</section>",
    ]
    if report.incomplete:
        parts.append(
            '<p class="banner"><strong>This report is incomplete.</strong> '
            "A lookup did not answer, so the grade does not cover that item. "
            "The skipped lines are at the bottom.</p>"
        )
    for note in report.notes:
        parts.append(f'<p class="note">{escape(note)}</p>')
    parts.append("<main>")
    urgent = _by_severity(report, {"critical", "high"})
    parts.extend(_section("What to do first", urgent, empty="Nothing urgent is on this list."))
    parts.extend(_section("Do these soon", _by_severity(report, {"medium"})))
    parts.extend(_section("When you have a minute", _by_severity(report, {"low"})))
    parts.extend(_section("Good to know", report.infos()))
    if report.passes():
        items = "".join(f"<li>{escape(item.title)}</li>" for item in report.passes())
        parts.append("<h2>In good shape</h2>")
        parts.append(f'<ul class="passes">{items}</ul>')
    if report.diagnostics:
        parts.append("<h2>Checks that did not answer</h2>")
        for item in report.diagnostics:
            parts.append(f'<p class="skip">{escape(item)}</p>')
    parts.append("<h2>How this report was made</h2>")
    parts.append(
        "<p>Castalia read public DNS, made one ordinary request for the homepage, "
        "and asked the domain registry's public record when the name expires. "
        "It did not scan ports, crawl the site, guess DKIM names, try passwords, "
        "or save the page itself.</p>"
    )
    parts.append("<ul>")
    for source in report.sources:
        parts.append(f"<li>{escape(source)}</li>")
    parts.append("</ul>")
    parts.append(
        "<p>Hand this file to the person who runs your website or email. "
        "Each item says who can fix it and gives you a sentence you can forward.</p>"
    )
    parts.append("</main>")
    parts.append(
        "<footer>"
        f"<p>Castalia {escape(report.version)} by Mathena Labs. "
        "Apache-2.0. This is a snapshot of public information, not a promise that the site is safe. "
        '<a href="https://github.com/mathena-labs/castalia">github.com/mathena-labs/castalia</a></p>'
        "</footer>"
    )
    parts.append("</div></body></html>\n")
    return "\n".join(parts)


def _by_severity(report: Report, severities: set[str]) -> list[Observation]:
    return [item for item in report.findings() if item.severity.value in severities]


def _section(title: str, items: list[Observation], *, empty: str | None = None) -> list[str]:
    if not items and empty is None:
        return []
    parts = [f"<h2>{escape(title)}</h2>"]
    if not items:
        parts.append(f"<p>{escape(empty or '')}</p>")
        return parts
    for item in items:
        evidence = "".join(f"<li>{escape(line)}</li>" for line in item.evidence)
        fix = ""
        if item.status == "fail" and item.fix:
            fix = f'<p class="fix"><span>What to do. </span>{escape(item.fix)}</p>'
        who = f'<p class="who"><span>Who can do this. </span>{escape(item.who)}</p>' if item.who else ""
        parts.append(
            f'<article class="card {escape(item.severity.value)}">'
            f'<span class="pill {escape(item.severity.value)}">{escape(item.severity.value)}</span>'
            f"<h3>{escape(item.title)}</h3>"
            f'<p class="id">{escape(item.id)}</p>'
            f"<p>{escape(item.why)}</p>"
            f"{fix}{who}"
            f'<ul class="evidence">{evidence}</ul>'
            "</article>"
        )
    return parts
