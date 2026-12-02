"""Turn findings into a letter grade a small-business owner can read."""

from __future__ import annotations

from castalia.models import Grade, Observation, Severity

PENALTY: dict[Severity, int] = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 8,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

_LABELS = {
    "A": "In good shape",
    "B": "Worth a look",
    "C": "Needs work",
    "D": "Important gaps",
    "F": "Act soon",
}

_SUMMARIES = {
    "A": (
        "The public checks look solid. Anything below is a small note, and nothing here needs a same-day call."
    ),
    "B": (
        "The basics are in place. Handle the items under “Do these soon” the next time you talk to "
        "the person who runs your email or website."
    ),
    "C": (
        "Customers can still reach you, and a few gaps make impersonation or a browser warning more likely. "
        "Start with the list at the top."
    ),
    "D": (
        "Several important protections are missing or close to a deadline. "
        "Work the list at the top before the smaller notes."
    ),
    "F": (
        "Something that lets other people send mail as you, or that will make the site look broken "
        "to a customer, needs attention before the smaller items."
    ),
}


def letter_for(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def grade_observations(observations: list[Observation], *, incomplete: bool) -> Grade:
    """Score failing items. Info and passes do not move the number.

    A critical item forces F. A high item forces C or lower. A medium item forces B or lower.
    An incomplete report keeps that score and says the grade is partial.
    """
    findings = [item for item in observations if item.status == "fail"]
    score = 100 - sum(PENALTY[item.severity] for item in findings)
    score = max(0, min(100, score))
    if any(item.severity == Severity.CRITICAL for item in findings):
        score = min(score, 59)
    elif any(item.severity == Severity.HIGH for item in findings):
        score = min(score, 79)
    elif any(item.severity == Severity.MEDIUM for item in findings):
        score = min(score, 89)
    letter = letter_for(score)
    summary = _SUMMARIES[letter]
    if incomplete:
        summary = (
            "Some checks did not answer, so treat this grade as partial. " + summary
        )
    return Grade(letter=letter, score=score, label=_LABELS[letter], summary=summary)
