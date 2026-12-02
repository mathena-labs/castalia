"""Terminal report. Plain text so it stays readable in logs and in CI."""

from __future__ import annotations

from castalia.models import Report


def render_pretty(report: Report) -> str:
    grade = report.grade
    lines = [
        f"Castalia {report.version}    {report.domain}    grade {grade.letter} ({grade.score})",
        "You confirmed you are authorized to check this domain.",
        "Passive checks only. DNS, one homepage request, and RDAP. No port scan.",
        "",
        f"Grade {grade.letter}. {grade.label}. {grade.summary}",
        "",
    ]
    sections = [
        ("DO THESE FIRST", [item for item in report.findings() if item.severity.value in {"critical", "high"}]),
        ("DO THESE SOON", [item for item in report.findings() if item.severity.value == "medium"]),
        ("WHEN YOU HAVE A MINUTE", [item for item in report.findings() if item.severity.value == "low"]),
        ("GOOD TO KNOW", report.infos()),
    ]
    for title, items in sections:
        if not items:
            continue
        lines.append(title)
        for item in items:
            lines.append(f"{item.severity.value.upper():<10} {item.id}  {item.title}")
            detail = item.evidence[0] if item.evidence else item.why
            for wrapped in _wrap(detail, 88):
                lines.append(f"           {wrapped}")
        lines.append("")
    if report.passes():
        lines.append("IN GOOD SHAPE")
        for item in report.passes():
            lines.append(f"OK        {item.title}")
            for detail in item.evidence:
                for wrapped in _wrap(detail, 88):
                    lines.append(f"           {wrapped}")
        lines.append("")
    for note in report.notes:
        lines.append(f"NOTE      {note}")
    for item in report.diagnostics:
        lines.append(f"SKIPPED   {item}")
    if report.notes or report.diagnostics:
        lines.append("")
    code = 2 if report.failed else 0
    lines.append(f"exit {code}  (--fail-on {report.fail_on})")
    return "\n".join(lines) + "\n"


def _wrap(text: str, width: int) -> list[str]:
    words = text.split()
    if not words:
        return [text]
    lines = []
    current = words[0]
    for word in words[1:]:
        trial = f"{current} {word}"
        if len(trial) > width:
            lines.append(current)
            current = word
        else:
            current = trial
    lines.append(current)
    return lines
