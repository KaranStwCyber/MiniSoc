# Detection Rules & Tuning Guide

## Severity Rubric

- **Low (`risk_score ~20`)**: Informational anomalies unlikely to represent compromise alone.
- **Medium (`risk_score ~50`)**: Suspicious activity requiring analyst review (e.g., brute-force noise, new user creation, interactive `sudo` shell, port scan).
- **High (`risk_score ~75`)**: High-impact or likely malicious behavior (e.g., root SSH login, `sudo` group addition, IOC match, persistence file change, brute-force followed by success).
- **Critical (`risk_score 95+`)**: Confirmed compromise indicators or High-severity detections corroborated by an active threat intelligence IOC match (e.g., `R2` + Feodo Tracker IP).

## Rule Catalogue

| ID | File | Type | Window / Threshold | False-Positive Notes |
|---|---|---|---|---|
| `R1` | `rules/ssh_brute_force.yaml` | `threshold` | 10 failures / 120s | Misconfigured SSH automation retrying keys |
| `R2` | `rules/ssh_success_after_failures.yaml` | `sequence` | 10 failures then success / 600s | Legit admin mistyping password 10+ times |
| `R3` | `rules/root_ssh_login.yaml` | `match` | Single event | Break-glass maintenance if root SSH enabled |
| `R4` | `rules/new_user_created.yaml` | `match` | Single event | Package installs creating service users |
| `R5` | `rules/sudo_shell.yaml` | `match` | Single event | Interactive troubleshooting shells |
| `R6` | `rules/user_added_to_sudo.yaml` | `match` | Single event | Authorized admin onboarding |
| `R7` | `rules/port_scan.yaml` | `threshold` | 20 distinct ports / 60s | Authorized vulnerability scanners |
| `R8` | `rules/known_bad_ip.yaml` | `enrichment` | Active IOC match | Stale blocklist IPs or shared cloud egress |
| `R9` | `rules/persistence_file_change.yaml` | `match` | File hash delta | Package updates touching cron/sudoers |
| `R10` | `rules/web_brute_force.yaml` | `threshold` | 10 HTTP 401/403 / 120s | Misconfigured scripts or expired API keys |

## False-Positive Measurement

`tests/test_rules.py` validates every rule with both positive trigger fixtures and negative benign fixtures (including boundary tests: 9 vs 10 failures, 119s vs 121s window, and `tests/fixtures/auth_benign.log` producing `0` alerts).
