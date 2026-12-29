"""CLI tests using Typer's CliRunner."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from minisoc.cli import app
from minisoc.config import get_settings

runner = CliRunner()


def test_cli_rules_and_replay_and_report(tmp_path: Path, monkeypatch) -> None:
    db_path = tmp_path / "cli_test.db"
    monkeypatch.setenv("MINISOC_DB_URL", f"sqlite:///{db_path}")
    get_settings.cache_clear()

    res_list = runner.invoke(app, ["rules", "list"])
    assert res_list.exit_code == 0
    assert "R1" in res_list.stdout

    res_test = runner.invoke(app, ["rules", "test"])
    assert res_test.exit_code == 0
    assert "[PASS] R1" in res_test.stdout

    res_replay = runner.invoke(app, ["replay", "tests/fixtures/auth_attack.log", "--year", "2026"])
    assert res_replay.exit_code == 0
    assert "inserted=16" in res_replay.stdout

    out_md = tmp_path / "report.md"
    res_report = runner.invoke(app, ["report", "1", "--out", str(out_md), "--no-generate-ai"])
    assert res_report.exit_code == 0
    assert out_md.exists()
    assert "# Incident Report: Alert #1" in out_md.read_text(encoding="utf-8")
    get_settings.cache_clear()
