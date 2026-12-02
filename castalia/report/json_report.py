"""JSON report for scripts."""

from __future__ import annotations

import json

from castalia.models import Report


def render_json(report: Report) -> str:
    payload = report.model_dump(mode="json")
    payload["tool"] = "castalia"
    return json.dumps(payload, indent=2) + "\n"
