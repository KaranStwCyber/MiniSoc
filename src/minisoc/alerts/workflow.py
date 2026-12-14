"""Alert triage workflow: status transitions, resolutions, and append-only audit notes."""

from __future__ import annotations

from minisoc.db.models import AlertHistoryORM, AlertORM
from minisoc.db.repository import Repository
from minisoc.models import AlertResolution, AlertStatus


class AlertWorkflowError(Exception):
    """Raised on invalid alert workflow transition or missing alert."""


def transition_alert_status(
    repo: Repository,
    alert_id: int,
    new_status: AlertStatus,
    actor: str = "analyst",
    resolution: AlertResolution | None = None,
    note: str | None = None,
) -> AlertORM:
    """Update an alert's triage status and record an immutable audit entry."""
    alert = repo.get_alert(alert_id)
    if alert is None:
        raise AlertWorkflowError(f"Alert {alert_id} not found")

    if new_status == AlertStatus.RESOLVED and resolution is None:
        raise AlertWorkflowError("Resolving an alert requires a resolution disposition")

    old_status = alert.status
    alert.status = new_status.value
    if new_status == AlertStatus.RESOLVED and resolution is not None:
        alert.resolution = resolution.value
    elif new_status != AlertStatus.RESOLVED:
        alert.resolution = None

    repo.session.add(
        AlertHistoryORM(
            alert_id=alert.id,
            actor=actor,
            action="status_changed",
            old_value=old_status,
            new_value=(
                f"{new_status.value} ({resolution.value})" if resolution else new_status.value
            ),
            note_text=note,
        )
    )
    repo.session.flush()
    return alert


def add_alert_note(
    repo: Repository,
    alert_id: int,
    note_text: str,
    actor: str = "analyst",
) -> AlertHistoryORM:
    """Append an analyst investigation note to an alert's audit history."""
    alert = repo.get_alert(alert_id)
    if alert is None:
        raise AlertWorkflowError(f"Alert {alert_id} not found")

    cleaned = note_text.strip()
    if not cleaned:
        raise AlertWorkflowError("Note text cannot be empty")

    entry = AlertHistoryORM(
        alert_id=alert.id,
        actor=actor,
        action="note_added",
        note_text=cleaned,
    )
    repo.session.add(entry)
    repo.session.flush()
    return entry
