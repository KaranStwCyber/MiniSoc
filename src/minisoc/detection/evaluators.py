"""Rule evaluators for match, threshold, sequence, and enrichment rules."""

from __future__ import annotations

import re
from collections import defaultdict, deque
from collections.abc import Callable
from typing import Any

from minisoc.detection.loader import DetectionRule
from minisoc.models import DetectionMatch, IOCMatch, NormalizedEvent


def _get_field(ev: NormalizedEvent, field: str) -> Any:
    return getattr(ev, field, None)


def event_matches_conditions(ev: NormalizedEvent, conditions: dict[str, Any]) -> bool:
    """Evaluate declarative field conditions against a single NormalizedEvent."""
    for key, expected in conditions.items():
        if key.endswith("__contains_any"):
            field = key.removesuffix("__contains_any")
            actual = str(_get_field(ev, field) or "")
            if not any(str(item) in actual for item in expected):
                return False
        elif key.endswith("__contains"):
            field = key.removesuffix("__contains")
            actual = str(_get_field(ev, field) or "")
            if str(expected) not in actual:
                return False
        elif key.endswith("__regex"):
            field = key.removesuffix("__regex")
            actual = str(_get_field(ev, field) or "")
            if not re.search(str(expected), actual):
                return False
        elif key.endswith("__in"):
            field = key.removesuffix("__in")
            actual_val = _get_field(ev, field)
            if actual_val not in expected:
                return False
        elif key.endswith("__ne"):
            field = key.removesuffix("__ne")
            if _get_field(ev, field) == expected:
                return False
        else:
            if _get_field(ev, key) != expected:
                return False
    return True


def _entity_for_event(ev: NormalizedEvent, entity_field: str) -> str:
    val = _get_field(ev, entity_field)
    if val is not None and str(val).strip():
        return str(val)
    return ev.host


def evaluate_match_rule(rule: DetectionRule, events: list[NormalizedEvent]) -> list[DetectionMatch]:
    """Evaluate a single-event match rule."""
    matches: list[DetectionMatch] = []
    for ev in events:
        if event_matches_conditions(ev, rule.conditions):
            entity = _entity_for_event(ev, rule.entity_field)
            matches.append(
                DetectionMatch(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    mitre=rule.mitre,
                    title=f"{rule.name} ({entity})",
                    description=rule.description,
                    entity_key=f"{rule.entity_field}:{entity}",
                    evidence_event_ids=[ev.id] if ev.id is not None else [],
                    first_seen=ev.timestamp_utc,
                    last_seen=ev.timestamp_utc,
                    occurrence_count=1,
                    recommended_response=rule.recommended_response,
                )
            )
    return matches


def evaluate_threshold_rule(
    rule: DetectionRule, events: list[NormalizedEvent]
) -> list[DetectionMatch]:
    """Evaluate a sliding time-window threshold rule grouped by entity_field."""
    grouped: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for ev in sorted(events, key=lambda e: e.timestamp_utc):
        if event_matches_conditions(ev, rule.conditions):
            entity = _entity_for_event(ev, rule.entity_field)
            grouped[entity].append(ev)

    matches: list[DetectionMatch] = []
    for entity, ev_list in grouped.items():
        window: deque[NormalizedEvent] = deque()
        triggered_event_ids: set[int] = set()

        for ev in ev_list:
            window.append(ev)
            while (
                window
                and (ev.timestamp_utc - window[0].timestamp_utc).total_seconds()
                > rule.window_seconds
            ):
                window.popleft()

            if rule.distinct_field:
                distinct_vals = {
                    _get_field(item, rule.distinct_field)
                    for item in window
                    if _get_field(item, rule.distinct_field) is not None
                }
                count_val = len(distinct_vals)
            else:
                count_val = len(window)

            if count_val >= rule.threshold:
                new_ids = [
                    item.id
                    for item in window
                    if item.id is not None and item.id not in triggered_event_ids
                ]
                # Emit one detection per threshold window burst unless new evidence arrives
                if not matches or matches[-1].entity_key != f"{rule.entity_field}:{entity}":
                    emit = True
                else:
                    prev = matches[-1]
                    gap = (ev.timestamp_utc - prev.last_seen).total_seconds()
                    emit = gap > rule.window_seconds

                if emit:
                    matches.append(
                        DetectionMatch(
                            rule_id=rule.id,
                            rule_name=rule.name,
                            severity=rule.severity,
                            mitre=rule.mitre,
                            title=f"{rule.name} ({entity})",
                            description=rule.description,
                            entity_key=f"{rule.entity_field}:{entity}",
                            evidence_event_ids=[item.id for item in window if item.id is not None],
                            first_seen=window[0].timestamp_utc,
                            last_seen=window[-1].timestamp_utc,
                            occurrence_count=count_val,
                            recommended_response=rule.recommended_response,
                        )
                    )
                    triggered_event_ids.update(new_ids)
                else:
                    # Extend current detection burst with additional evidence
                    prev = matches[-1]
                    prev.last_seen = ev.timestamp_utc
                    prev.occurrence_count = max(prev.occurrence_count, count_val)
                    for item in window:
                        if item.id is not None and item.id not in prev.evidence_event_ids:
                            prev.evidence_event_ids.append(item.id)
    return matches


def evaluate_sequence_rule(
    rule: DetectionRule, events: list[NormalizedEvent]
) -> list[DetectionMatch]:
    """Evaluate a sequence rule: N first_step events followed by then_step within window."""
    assert rule.first_step is not None
    assert rule.then_step is not None

    grouped: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for ev in sorted(events, key=lambda e: e.timestamp_utc):
        entity = _entity_for_event(ev, rule.entity_field)
        grouped[entity].append(ev)

    matches: list[DetectionMatch] = []
    for entity, ev_list in grouped.items():
        first_buffer: deque[NormalizedEvent] = deque()
        for ev in ev_list:
            if event_matches_conditions(ev, rule.first_step.conditions):
                first_buffer.append(ev)
                continue

            if event_matches_conditions(ev, rule.then_step.conditions):
                while (
                    first_buffer
                    and (ev.timestamp_utc - first_buffer[0].timestamp_utc).total_seconds()
                    > rule.window_seconds
                ):
                    first_buffer.popleft()

                prior = [item for item in first_buffer if item.timestamp_utc <= ev.timestamp_utc]
                if len(prior) >= rule.first_step.min_count:
                    ev_ids = [item.id for item in prior if item.id is not None]
                    if ev.id is not None:
                        ev_ids.append(ev.id)
                    matches.append(
                        DetectionMatch(
                            rule_id=rule.id,
                            rule_name=rule.name,
                            severity=rule.severity,
                            mitre=rule.mitre,
                            title=f"{rule.name} ({entity})",
                            description=rule.description,
                            entity_key=f"{rule.entity_field}:{entity}",
                            evidence_event_ids=ev_ids,
                            first_seen=prior[0].timestamp_utc,
                            last_seen=ev.timestamp_utc,
                            occurrence_count=len(prior) + 1,
                            recommended_response=rule.recommended_response,
                        )
                    )
    return matches


def evaluate_enrichment_rule(
    rule: DetectionRule,
    events: list[NormalizedEvent],
    lookup_ioc: Callable[[str], list[IOCMatch]],
) -> list[DetectionMatch]:
    """Evaluate an IOC enrichment-driven rule against IP fields."""
    matches: list[DetectionMatch] = []
    for ev in events:
        if rule.conditions and not event_matches_conditions(ev, rule.conditions):
            continue

        matched_ip: str | None = None
        matched_iocs: list[IOCMatch] = []
        for field in rule.check_fields:
            val = _get_field(ev, field)
            if isinstance(val, str) and val.strip():
                hits = [hit for hit in lookup_ioc(val.strip()) if not hit.is_stale]
                if hits:
                    matched_ip = val.strip()
                    matched_iocs = hits
                    break

        if matched_ip and matched_iocs:
            feeds = ", ".join(sorted({hit.source_feed for hit in matched_iocs}))
            matches.append(
                DetectionMatch(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    mitre=rule.mitre,
                    title=f"{rule.name} ({matched_ip})",
                    description=f"{rule.description} Matched feeds: {feeds}.",
                    entity_key=f"ip:{matched_ip}",
                    evidence_event_ids=[ev.id] if ev.id is not None else [],
                    first_seen=ev.timestamp_utc,
                    last_seen=ev.timestamp_utc,
                    occurrence_count=1,
                    recommended_response=rule.recommended_response,
                )
            )
    return matches
