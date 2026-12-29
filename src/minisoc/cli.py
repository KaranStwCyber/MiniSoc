"""Typer CLI entrypoint for MiniSOC."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import typer
import uvicorn
from sqlalchemy.orm import Session, sessionmaker

from minisoc.ai.llm_client import create_llm_client
from minisoc.ai.report import export_markdown_report
from minisoc.ai.validate import generate_alert_summary
from minisoc.collectors.auth_collector import AuthLogTailer, read_auth_log_file
from minisoc.collectors.connections_collector import ConnectionsCollector
from minisoc.collectors.file_watcher import PersistenceFileWatcher
from minisoc.config import Settings, get_settings
from minisoc.db.repository import Repository
from minisoc.db.session import create_db_engine, get_session_factory, init_db, session_scope
from minisoc.detection.harness import run_builtin_rule_tests
from minisoc.detection.loader import load_rules
from minisoc.intel.feeds import sync_ip_feed_from_file, sync_remote_feeds
from minisoc.logging_setup import configure_logging
from minisoc.models import RawRecord
from minisoc.network.flows import parse_pcap_to_flows
from minisoc.pipeline import ingest_and_detect

app = typer.Typer(name="minisoc", help="MiniSOC autonomous security operations CLI.")
rules_app = typer.Typer(help="Inspect and test YAML detection rules.")
intel_app = typer.Typer(help="Synchronize threat intelligence feeds.")
app.add_typer(rules_app, name="rules")
app.add_typer(intel_app, name="intel")


def _get_factory(db_url: str | None = None) -> tuple[Settings, sessionmaker[Session]]:
    cfg = get_settings()
    engine = create_db_engine(db_url or cfg.database.url)
    init_db(engine)
    return cfg, get_session_factory(engine)


@app.command()
def replay(
    path: Path = typer.Argument(..., exists=True, help="Path to auth.log, web log, or .pcap file."),
    host: str = typer.Option("lab-vm-01", help="Host label for ingested records."),
    source_type: str = typer.Option(
        "auth_log", help="Log source type for text logs (auth_log or web_log)."
    ),
    year: int | None = typer.Option(None, help="Explicit year for yearless syslog lines."),
) -> None:
    """Replay an auth.log or .pcap file through the ingestion and detection pipeline."""
    cfg, factory = _get_factory()
    configure_logging(cfg.log_level)
    rules = load_rules(cfg.paths.rules_dir)

    if path.suffix.lower() in {".pcap", ".pcapng"}:
        flows = parse_pcap_to_flows(path, host=host)
        records = [
            RawRecord(
                source_type="network_flow",
                host=host,
                timestamp_ingested=f.start_time,
                raw_text=(
                    f"flow {f.protocol} {f.src_ip}:{f.src_port} -> "
                    f"{f.dst_ip}:{f.dst_port} packets={f.packets} bytes={f.bytes_out}"
                ),
                metadata={
                    "timestamp_utc": f.start_time,
                    "event_category": "network",
                    "event_action": "network_flow",
                    "event_outcome": "success",
                    "source_ip": f.src_ip,
                    "source_port": f.src_port,
                    "dest_ip": f.dst_ip,
                    "dest_port": f.dst_port,
                    "message": (
                        f"{f.protocol} flow {f.src_ip}:{f.src_port} -> {f.dst_ip}:{f.dst_port}"
                    ),
                },
            )
            for f in flows
        ]
        with session_scope(factory) as session:
            repo = Repository(session)
            for f in flows:
                repo.add_network_flow(
                    start_time=f.start_time,
                    end_time=f.end_time,
                    host=f.host,
                    src_ip=f.src_ip,
                    src_port=f.src_port,
                    dst_ip=f.dst_ip,
                    dst_port=f.dst_port,
                    protocol=f.protocol,
                    bytes_out=f.bytes_out,
                    packets=f.packets,
                )
            res = ingest_and_detect(
                repo,
                records,
                rules,
                dedup_window_seconds=cfg.detection.dedup_window_seconds,
                stale_after_days=cfg.intel.stale_after_days,
            )
    else:
        raw_records = read_auth_log_file(path, host=host)
        records = [
            RawRecord(source_type=source_type, host=r.host, raw_text=r.raw_text)
            for r in raw_records
        ]
        with session_scope(factory) as session:
            repo = Repository(session)
            res = ingest_and_detect(
                repo,
                records,
                rules,
                reference_year=year,
                dedup_window_seconds=cfg.detection.dedup_window_seconds,
                stale_after_days=cfg.intel.stale_after_days,
            )

    typer.echo(
        f"Replayed {res.records_received} records: "
        f"inserted={res.events_inserted}, dedup={res.events_deduplicated}, "
        f"parse_failures={res.parse_failures}, detections={res.detections_fired}, "
        f"alerts_affected={res.alerts_affected}"
    )


@rules_app.command("list")
def rules_list() -> None:
    """List loaded detection rules with severity and MITRE ATT&CK mapping."""
    cfg = get_settings()
    rules = load_rules(cfg.paths.rules_dir)
    if not rules:
        typer.echo("No enabled rules found.")
        raise typer.Exit(code=1)
    for r in rules:
        mitre_str = ", ".join(r.mitre)
        typer.echo(
            f"{r.id:<4} | {r.severity.value.upper():<8} | {r.type:<10} | {r.name} [{mitre_str}]"
        )


@rules_app.command("test")
def rules_test() -> None:
    """Run built-in positive and negative unit checks for all loaded rules."""
    cfg = get_settings()
    rules = load_rules(cfg.paths.rules_dir)
    results = run_builtin_rule_tests(rules)
    failed = 0
    for rule_id, ok, detail in results:
        status_str = "PASS" if ok else "FAIL"
        typer.echo(f"[{status_str}] {rule_id}: {detail}")
        if not ok:
            failed += 1
    if failed:
        raise typer.Exit(code=1)


@intel_app.command("sync")
def intel_sync(
    file: Path | None = typer.Option(None, help="Optional local blocklist file to load."),
    feed_name: str = typer.Option("local_feed", help="Feed name when loading a local file."),
) -> None:
    """Sync threat intelligence IP blocklists into the local IOC database."""
    cfg, factory = _get_factory()
    configure_logging(cfg.log_level)
    with session_scope(factory) as session:
        repo = Repository(session)
        if file is not None:
            count = sync_ip_feed_from_file(repo, feed_name=feed_name, file_path=file)
            typer.echo(f"Synced {count} IOCs from {file}")
        else:
            summary = sync_remote_feeds(
                repo,
                feeds=cfg.intel.feeds,
                timeout_seconds=cfg.intel.timeout_seconds,
            )
            for name, count in summary.items():
                typer.echo(f"{name}: {count} IOCs synced")


@app.command()
def run(
    once: bool = typer.Option(False, help="Run a single polling cycle and exit."),
    interval: int | None = typer.Option(None, help="Override polling interval in seconds."),
) -> None:
    """Start live host monitoring (auth.log tail, connections, persistence files)."""
    cfg, factory = _get_factory()
    configure_logging(cfg.log_level)
    rules = load_rules(cfg.paths.rules_dir)
    poll_sec = interval or cfg.app.poll_interval_seconds

    tailer = AuthLogTailer(
        log_path=cfg.paths.auth_log_path,
        checkpoint_path=cfg.paths.checkpoint_file,
        host=cfg.app.host_name,
    )
    conns = ConnectionsCollector(host=cfg.app.host_name)
    watcher = PersistenceFileWatcher(
        paths=cfg.resolved_watched_files(),
        host=cfg.app.host_name,
    )

    typer.echo(f"Starting MiniSOC live monitoring (interval={poll_sec}s, host={cfg.app.host_name})")
    while True:
        records = tailer.poll() + conns.poll() + watcher.poll()
        if records:
            with session_scope(factory) as session:
                repo = Repository(session)
                res = ingest_and_detect(
                    repo,
                    records,
                    rules,
                    dedup_window_seconds=cfg.detection.dedup_window_seconds,
                    stale_after_days=cfg.intel.stale_after_days,
                )
                typer.echo(
                    f"Poll cycle: events={res.events_inserted}, alerts={res.alerts_affected}"
                )
        if once:
            break
        time.sleep(poll_sec)


@app.command()
def report(
    alert_id: int = typer.Argument(..., help="Alert ID to export."),
    out: Path | None = typer.Option(None, help="Optional file path to save the Markdown report."),
    generate_ai: bool = typer.Option(
        True, help="Generate an AI/fallback summary first if none exists."
    ),
) -> None:
    """Export a Markdown incident report for an alert."""
    cfg, factory = _get_factory()
    with session_scope(factory) as session:
        repo = Repository(session)
        if generate_ai and repo.get_latest_ai_summary(alert_id) is None:
            alert = repo.get_alert(alert_id)
            rules = load_rules(cfg.paths.rules_dir)
            rule_obj = next((r for r in rules if r.id == alert.rule_id), None) if alert else None
            llm = create_llm_client(cfg)
            generate_alert_summary(
                repo,
                alert_id=alert_id,
                llm_client=llm,
                ai_enabled=cfg.ai.enabled,
                recommended_response=rule_obj.recommended_response if rule_obj else None,
            )
        md = export_markdown_report(repo, alert_id)

    if out is not None:
        out.write_text(md, encoding="utf-8")
        typer.echo(f"Wrote incident report to {out}")
    else:
        typer.echo(md)


@app.command("api")
def serve_api(
    host: str | None = typer.Option(None, help="API bind host."),
    port: int | None = typer.Option(None, help="API bind port."),
) -> None:
    """Start the FastAPI REST server."""
    cfg = get_settings()
    uvicorn.run(
        "minisoc.api.main:app",
        host=host or cfg.api.host,
        port=port or cfg.api.port,
        reload=False,
    )


@app.command("dashboard")
def serve_dashboard(
    host: str | None = typer.Option(None, help="Bind host for the SOC Web Console."),
    port: int | None = typer.Option(None, help="Bind port for the SOC Web Console."),
) -> None:
    """Launch the custom FastAPI Dark SOC Web Console (and REST API)."""
    cfg = get_settings()
    bind_host = host or cfg.api.host
    bind_port = port or cfg.api.port
    typer.echo(f"MiniSOC Dark Console running at http://{bind_host}:{bind_port}/")
    typer.echo(f"OpenAPI docs available at      http://{bind_host}:{bind_port}/docs")
    uvicorn.run(
        "minisoc.api.main:app",
        host=bind_host,
        port=bind_port,
        reload=False,
    )


@app.command("streamlit")
def serve_streamlit(
    port: int = typer.Option(8501, help="Legacy Streamlit server port."),
) -> None:
    """Launch the legacy Streamlit SOC dashboard."""
    from streamlit.web import cli as stcli

    app_path = Path(__file__).parent / "dashboard" / "app.py"
    sys.argv = ["streamlit", "run", str(app_path), "--server.port", str(port)]
    stcli.main()


if __name__ == "__main__":
    app()
