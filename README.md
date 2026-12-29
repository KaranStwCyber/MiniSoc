# MiniSOC

![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)
![CI](https://img.shields.io/badge/CI-GitHub%20Actions-brightgreen.svg)

A lightweight, free, open-source mini-SOC platform that ingests Linux authentication and network telemetry, detects attacks with MITRE ATT&CK-mapped YAML rules, enriches alerts with threat intelligence, tracks investigations, and uses a local AI model (with deterministic fallback) to summarize incidents.

> **Human-in-the-Loop Boundary:** MiniSOC automates collection, normalization, deterministic detection, enrichment, and triage preparation. It **never** auto-blocks IPs or modifies alert status via AI—analysts decide and act.

---

## Screenshots

### Security Overview
Real-time host telemetry, alert posture, normalized event mix, active processes, and threat intelligence feed coverage.

![MiniSOC Security Overview](docs/images/dashboard.png)

### Alerts & Triage
Filtered alert queue with severity/risk scores, MITRE ATT&CK mappings, analyst playbooks, and evidence timelines.

![MiniSOC Alerts and Triage](docs/images/alerts.png)

### AI Investigation Summary
Grounded incident brief citing exact evidence event IDs with an explicit human-verification banner.

![MiniSOC Investigation Summary](docs/images/summary.png)

### Triage Decision & Audit Trail
Status/resolution controls, analyst notes, and append-only audit history including alert deduplication events.

![MiniSOC Triage Decision and Audit Trail](docs/images/audit.png)

---

## Architecture

```mermaid
flowchart LR
    A["Linux Telemetry<br/>(auth.log, psutil, file watch)"] --> C["Collectors"]
    B["PCAP Files<br/>(Scapy)"] --> F["Flow Builder"]
    C --> P["Parsers & UTC Normalizer"]
    F --> P
    P -->|Valid| DB[("SQLite<br/>events & flows")]
    P -->|Malformed| DL[("Dead-Letter<br/>parse_failures")]
    TI["Threat Intel Feeds<br/>(Feodo, Tor, Spamhaus)"] --> IOC[("iocs table")]
    DB --> D["Detection Engine<br/>(YAML: match / threshold / sequence / enrichment)"]
    IOC --> D
    D --> AM["Alert Management<br/>(dedup, status workflow, audit history)"]
    IOC --> AM
    AM <--> AI["AI Assistant<br/>(Ollama / Template Fallback)"]
    AM <--> API["FastAPI REST API<br/>(API-key auth)"]
    DB <--> DASH["Streamlit Dashboard"]
    AM <--> DASH
```

---

## Core Capabilities

- **Log & Host Telemetry Pipeline:** Batch replay and checkpointed live tailing of `auth.log` (resilient to log rotation), `psutil` connection/listening-port monitoring, and hash-based persistence file integrity watching.
- **ECS-Inspired Normalization & Dead-Letter Queue:** Normalizes `sshd`, `sudo`, `useradd`, and `usermod` logs to UTC with SHA-256 deduplication fingerprints; malformed lines are captured in `parse_failures` instead of being silently dropped.
- **Declarative YAML Detection Engine:** Supports `match`, sliding-window `threshold`, `sequence`, and `enrichment` rules with positive/negative test harness and documented severity rubric (`low`, `medium`, `high`, `critical`).
- **Network Analysis:** Parses `.pcap` files into flows via Scapy and detects TCP/UDP port scans (`>= 20` distinct ports in 60s).
- **Threat Intelligence:** Syncs IP blocklists locally with graceful offline fallback, enriches alerts, and flags stale IOCs.
- **Alert Lifecycle & Audit Trail:** Deduplicates burst detections, enforces `new -> investigating -> resolved` workflow with disposition (`true_positive`, `false_positive`, `benign`), and records an append-only `alert_history` audit trail.
- **Grounded Local AI Assistant:** Assembles sanitized, capped evidence packets inside untrusted-data delimiters, validates cited `event_id`s against evidence to block hallucinations, supports local Ollama (`qwen2.5:1.5b`) or FreeLLMAPI / OpenAI-compatible routers, and falls back to a deterministic template when offline.
- **REST API, CLI & Dashboard:** Authenticated FastAPI endpoints, Typer CLI (`minisoc`), and a multi-page Streamlit analyst dashboard.

---

## Detection Rules (MITRE ATT&CK Mapped)

| ID | Rule | Type | Severity | MITRE ATT&CK |
|---|---|---|---|---|
| **R1** | 10+ failed SSH logins from one IP within 2 minutes | Threshold | Medium | `T1110` Brute Force |
| **R2** | Successful SSH login after 10+ failures in 10 minutes | Sequence | High / Critical* | `T1110`, `T1078` |
| **R3** | Successful SSH login as `root` | Match | High | `T1078` Valid Accounts |
| **R4** | New local user account created (`useradd`) | Match | Medium | `T1136.001` Create Account |
| **R5** | `sudo` used to launch an interactive shell | Match | Medium | `T1548.003` Sudo |
| **R6** | User added to `sudo` or `wheel` group | Match | High | `T1098` Account Manipulation |
| **R7** | Source connects to 20+ distinct ports within 1 minute | Threshold | Medium | `T1046` Network Service Discovery |
| **R8** | Connection involving a threat-intel listed IP | Enrichment | High | `T1071` Application Layer Protocol |
| **R9** | Cron, sudoers, passwd, or `authorized_keys` modified | Match | High | `T1053.003`, `T1098.004` |
| **R10** | 10+ failed web/API auth attempts (HTTP 401/403) in 2 minutes | Threshold | Medium | `T1110.001` Password Guessing |

*\*R2 escalates to Critical when the source IP matches an active threat intelligence IOC.*

---

## Quickstart (Under 10 Minutes)

```bash
# 1. Clone and create virtual environment
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
cp .env.example .env

# 2. Validate rules and seed the interview demo scenario
minisoc rules list
minisoc rules test
python scripts/seed_demo_data.py

# 3. Launch the Dark SOC Web Console & API
minisoc dashboard    # http://127.0.0.1:8000/ (Console) and /docs (Swagger)
```

### Docker Compose

```bash
cp .env.example .env
docker compose up --build
```

---

## Running Tests & Security Checks

```bash
pytest --cov=minisoc --cov-report=term-missing
ruff check src tests
mypy src
bandit -c pyproject.toml -r src
```

---

## Key Design Decisions & Tradeoffs

- **Deterministic detection, advisory AI:** Rules are explainable YAML; AI only runs post-detection and cannot alter alert status.
- **SQLite first:** Zero-config single-host store with unique fingerprints and indexes; documented migration path to PostgreSQL for multi-host concurrency ([ADR-0001](docs/decisions/0001-use-sqlite-first.md)).
- **Micro-batch polling over Kafka:** 10–30s polling keeps the footprint laptop-friendly and easily replayable ([ADR-0002](docs/decisions/0002-micro-batch-polling.md)).
- **Template fallback for AI:** Works completely without Ollama or GPU hardware ([ADR-0003](docs/decisions/0003-advisory-local-ai.md)).

---

## Limitations & Future Work

- Single-host focus by default (multi-host HTTPS log shipping is a post-v1.0 stretch goal).
- Local logs can be tampered with if an attacker achieves root; shipping logs off-host is recommended for production.
- Future additions: Sigma rule converter, `auditd` syscall parser, and PostgreSQL deployment profile.

---

## Documentation

- [Architecture Guide](docs/architecture.md)
- [Detection Rules & Tuning](docs/detection-rules.md)
- [Threat Model](docs/threat-model.md)
- [Interview Notes & Tradeoffs](docs/interview-notes.md)
- [Architecture Decision Records](docs/decisions/0001-use-sqlite-first.md)
