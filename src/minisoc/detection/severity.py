"""Severity rubric and risk score computation."""

from __future__ import annotations

from minisoc.models import IOCMatch, Severity

_BASE_SCORES: dict[Severity, int] = {
    Severity.LOW: 20,
    Severity.MEDIUM: 50,
    Severity.HIGH: 75,
    Severity.CRITICAL: 95,
}


def compute_severity_and_risk(
    base_severity: Severity,
    rule_id: str,
    ioc_matches: list[IOCMatch] | None = None,
    occurrence_count: int = 1,
) -> tuple[Severity, int]:
    """Apply documented severity rubric, escalating on threat-intel hits."""
    severity = base_severity
    score = _BASE_SCORES[base_severity]

    active_iocs = [m for m in (ioc_matches or []) if not m.is_stale]
    if active_iocs:
        if rule_id == "R2" or base_severity == Severity.HIGH:
            severity = Severity.CRITICAL
            score = max(score, 95)
        elif base_severity == Severity.MEDIUM:
            severity = Severity.HIGH
            score = max(score, 80)

    if occurrence_count > 1:
        score = min(100, score + min(10, occurrence_count - 1))

    return severity, score
