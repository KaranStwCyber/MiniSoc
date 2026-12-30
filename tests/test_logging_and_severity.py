"""Unit tests for JSON logging setup and severity scoring."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime

import pytest

from minisoc.detection.severity import compute_severity_and_risk
from minisoc.logging_setup import configure_logging
from minisoc.models import IOCMatch, Severity


def _make_ioc(*, is_stale: bool = False) -> IOCMatch:
    now = datetime.now(UTC)
    return IOCMatch(
        type="ip",
        value="203.0.113.9",
        source_feed="feodo_tracker",
        first_seen=now,
        last_seen=now,
        is_stale=is_stale,
    )


def test_configure_logging_outputs_json(capsys: pytest.CaptureFixture[str]) -> None:
    configure_logging("INFO")
    logger = logging.getLogger("minisoc.test")
    logger.info("hello security")

    out = capsys.readouterr().out.strip()
    data = json.loads(out)

    assert data["level"] == "INFO"
    assert data["logger"] == "minisoc.test"
    assert data["message"] == "hello security"
    assert "timestamp" in data


def test_configure_logging_includes_exception(capsys: pytest.CaptureFixture[str]) -> None:
    configure_logging("ERROR")
    logger = logging.getLogger("minisoc.test")
    try:
        raise ValueError("boom")
    except ValueError:
        logger.exception("something failed")

    out = capsys.readouterr().out.strip()
    data = json.loads(out)

    assert data["level"] == "ERROR"
    assert "ValueError: boom" in data["exception"]


def test_severity_escalates_on_active_ioc() -> None:
    active_ioc = _make_ioc(is_stale=False)

    sev_r2, score_r2 = compute_severity_and_risk(Severity.HIGH, "R2", [active_ioc])
    assert sev_r2 == Severity.CRITICAL
    assert score_r2 >= 95

    sev_med, score_med = compute_severity_and_risk(Severity.MEDIUM, "R1", [active_ioc])
    assert sev_med == Severity.HIGH
    assert score_med >= 80


def test_severity_ignores_stale_ioc_and_caps_bonus() -> None:
    stale_ioc = _make_ioc(is_stale=True)

    sev, score = compute_severity_and_risk(Severity.MEDIUM, "R1", [stale_ioc], occurrence_count=1)
    assert sev == Severity.MEDIUM
    assert score == 50

    _, capped = compute_severity_and_risk(Severity.CRITICAL, "R2", occurrence_count=50)
    assert capped == 100
