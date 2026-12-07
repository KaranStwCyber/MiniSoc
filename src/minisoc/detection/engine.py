"""Detection engine coordinating rule evaluation across normalized events."""

from __future__ import annotations

from collections.abc import Callable

from minisoc.detection.evaluators import (
    evaluate_enrichment_rule,
    evaluate_match_rule,
    evaluate_sequence_rule,
    evaluate_threshold_rule,
)
from minisoc.detection.loader import DetectionRule
from minisoc.models import DetectionMatch, IOCMatch, NormalizedEvent


def _no_iocs(_ip: str) -> list[IOCMatch]:
    return []


class DetectionEngine:
    """Runs loaded YAML detection rules over normalized events."""

    def __init__(
        self,
        rules: list[DetectionRule],
        ioc_lookup: Callable[[str], list[IOCMatch]] | None = None,
    ) -> None:
        self.rules = rules
        self.ioc_lookup = ioc_lookup or _no_iocs

    def evaluate(self, events: list[NormalizedEvent]) -> list[DetectionMatch]:
        """Evaluate all enabled rules against the provided events."""
        if not events:
            return []

        ordered = sorted(events, key=lambda e: e.timestamp_utc)
        detections: list[DetectionMatch] = []

        for rule in self.rules:
            if rule.type == "match":
                detections.extend(evaluate_match_rule(rule, ordered))
            elif rule.type == "threshold":
                detections.extend(evaluate_threshold_rule(rule, ordered))
            elif rule.type == "sequence":
                detections.extend(evaluate_sequence_rule(rule, ordered))
            elif rule.type == "enrichment":
                detections.extend(evaluate_enrichment_rule(rule, ordered, self.ioc_lookup))

        return detections
