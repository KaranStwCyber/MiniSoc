"""Tests for alert deduplication, triage workflow, and append-only audit history."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from minisoc.alerts.service import create_or_update_alerts
from minisoc.alerts.workflow import AlertWorkflowError, add_alert_note, transition_alert_status
from minisoc.db.repository import Repository
from minisoc.models import AlertResolution, AlertStatus, DetectionMatch, NormalizedEvent, Severity


def test_alert_dedup_and_workflow_audit_trail(repo: Repository) -> None:
    t0 = datetime(2026, 11, 24, 10, 0, 0, tzinfo=UTC)
    ev1, _ = repo.insert_event_idempotent(
        NormalizedEvent(
            timestamp_utc=t0,
            host="vm",
            source_type="auth_log",
            event_action="ssh_login",
            event_outcome="success",
            user_name="root",
            source_ip="198.51.100.44",
            message="Accepted root",
            raw="raw-1",
        )
    )
    ev2, _ = repo.insert_event_idempotent(
        NormalizedEvent(
            timestamp_utc=t0,
            host="vm",
            source_type="auth_log",
            event_action="ssh_login",
            event_outcome="success",
            user_name="root",
            source_ip="198.51.100.44",
            message="Accepted root again",
            raw="raw-2",
        )
    )

    det1 = DetectionMatch(
        rule_id="R3",
        rule_name="Successful Root SSH Login",
        severity=Severity.HIGH,
        mitre=["T1078"],
        title="Successful Root SSH Login (198.51.100.44)",
        entity_key="source_ip:198.51.100.44",
        evidence_event_ids=[ev1.id],
        first_seen=t0,
        last_seen=t0,
        occurrence_count=1,
    )
    det2 = det1.model_copy(update={"evidence_event_ids": [ev2.id]})

    alerts1 = create_or_update_alerts(repo, [det1], dedup_window_seconds=300)
    alerts2 = create_or_update_alerts(repo, [det2], dedup_window_seconds=300)
    # Re-evaluating overlapping evidence IDs must not inflate occurrence_count
    det_overlap = det1.model_copy(
        update={"evidence_event_ids": [ev1.id, ev2.id], "occurrence_count": 2}
    )
    alerts3 = create_or_update_alerts(repo, [det_overlap], dedup_window_seconds=300)

    assert len(alerts1) == 1
    assert alerts1[0].id == alerts2[0].id == alerts3[0].id
    assert alerts3[0].occurrence_count == 2
    assert len(repo.get_alert_evidence_events(alerts1[0].id)) == 2

    # Transition without resolution when resolving must fail
    with pytest.raises(AlertWorkflowError):
        transition_alert_status(repo, alerts1[0].id, AlertStatus.RESOLVED)

    add_alert_note(repo, alerts1[0].id, "Checking jump host logs", actor="analyst_1")
    transition_alert_status(
        repo,
        alerts1[0].id,
        AlertStatus.RESOLVED,
        actor="analyst_1",
        resolution=AlertResolution.FALSE_POSITIVE,
        note="Confirmed maintenance window",
    )

    history = repo.get_alert_history(alerts1[0].id)
    actions = [h.action for h in history]
    assert actions == ["created", "dedup_updated", "note_added", "status_changed"]
