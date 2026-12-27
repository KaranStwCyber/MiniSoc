"""Tests for FastAPI endpoints, API-key auth, replay, and workflow transitions."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from minisoc.ai.llm_client import FakeLLMClient
from minisoc.api.main import create_app
from minisoc.config import Settings


def _test_client(tmp_path: Path) -> TestClient:
    cfg = Settings(
        db_url=f"sqlite:///{tmp_path / 'api_test.db'}",
        api_key="super-secret-test-key",
    )
    app = create_app(settings=cfg, llm_client=FakeLLMClient())
    return TestClient(app)


def test_api_auth_replay_and_alert_lifecycle(tmp_path: Path) -> None:
    client = _test_client(tmp_path)

    # Health & Web Console HTML are reachable
    assert client.get("/health").status_code == 200
    ui_resp = client.get("/")
    assert ui_resp.status_code == 200
    assert "MiniSOC" in ui_resp.text

    # Protected endpoints reject missing or bad keys
    assert client.get("/api/alerts").status_code == 401
    assert client.get("/api/alerts", headers={"X-API-Key": "wrong"}).status_code == 403
    assert client.get("/api/auth/verify", headers={"X-API-Key": "wrong"}).status_code == 403

    headers = {"X-API-Key": "super-secret-test-key"}
    assert client.get("/api/auth/verify", headers=headers).status_code == 200

    lines = Path("tests/fixtures/auth_attack.log").read_text(encoding="utf-8").splitlines()
    replay_resp = client.post(
        "/api/replay",
        headers=headers,
        json={"lines": lines, "host": "lab-vm-01", "reference_year": 2026},
    )
    assert replay_resp.status_code == 200
    assert replay_resp.json()["events_inserted"] == 16

    alerts = client.get("/api/alerts", headers=headers).json()
    assert len(alerts) >= 5
    alert_id = alerts[0]["id"]

    # Detail + AI summary + Markdown report
    detail = client.get(f"/api/alerts/{alert_id}", headers=headers)
    assert detail.status_code == 200
    assert len(detail.json()["evidence_events"]) >= 1

    ai_resp = client.post(f"/api/alerts/{alert_id}/ai-summary", headers=headers)
    assert ai_resp.status_code == 200
    assert "Incident Summary" in ai_resp.json()["output_text"]

    report_resp = client.get(f"/api/alerts/{alert_id}/report", headers=headers)
    assert report_resp.status_code == 200
    assert f"Alert #{alert_id}" in report_resp.text

    # Status transition + note
    bad_resolve = client.patch(
        f"/api/alerts/{alert_id}/status",
        headers=headers,
        json={"status": "resolved"},
    )
    assert bad_resolve.status_code == 400

    good_resolve = client.patch(
        f"/api/alerts/{alert_id}/status",
        headers=headers,
        json={"status": "resolved", "resolution": "true_positive", "note": "Verified attack"},
    )
    assert good_resolve.status_code == 200
    assert good_resolve.json()["status"] == "resolved"

    note_resp = client.post(
        f"/api/alerts/{alert_id}/notes",
        headers=headers,
        json={"note_text": "Escalated to IR"},
    )
    assert note_resp.status_code == 201

    ov = client.get("/api/overview", headers=headers)
    assert ov.status_code == 200
    assert "event_breakdown" in ov.json()
    assert "recent_events" in ov.json()
    assert client.get("/api/flows", headers=headers).status_code == 200
    assert len(client.get("/api/parse-failures", headers=headers).json()) == 1
    assert client.post("/api/collect/live", headers=headers).status_code == 200
    assert client.post("/api/db/clear", headers=headers).status_code == 200
    assert client.get("/api/alerts", headers=headers).json() == []

    # 10+ failed API key attempts trigger R10 in real time
    for _ in range(10):
        assert client.get("/api/auth/verify", headers={"X-API-Key": "bad"}).status_code == 403
    r10_alerts = client.get("/api/alerts?rule_id=R10", headers=headers).json()
    assert len(r10_alerts) == 1
    assert r10_alerts[0]["occurrence_count"] >= 10

    # Web log replay via source_type="web_log"
    web_lines = [
        f'198.51.100.77 - - [24/Nov/2026:10:01:{i:02d} +0000] "POST /login HTTP/1.1" 401 64'
        for i in range(10)
    ]
    web_resp = client.post(
        "/api/replay",
        headers=headers,
        json={"lines": web_lines, "host": "nginx-1", "source_type": "web_log"},
    )
    assert web_resp.status_code == 200
    assert web_resp.json()["events_inserted"] == 10
    assert web_resp.json()["alerts_affected"] == 1
