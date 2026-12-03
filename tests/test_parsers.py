"""Unit tests for syslog, SSH, sudo, useradd parsers and timestamp normalization."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from minisoc.models import RawRecord
from minisoc.parsers.base import MAX_LINE_LENGTH, ParseError, normalize_syslog_timestamp
from minisoc.parsers.dispatcher import parse_raw_record


def test_parse_ssh_failed_invalid_user() -> None:
    line = (
        "Nov 24 10:01:01 lab-vm-01 sshd[4101]: Failed password for invalid user admin "
        "from 203.0.113.9 port 51001 ssh2"
    )
    ev = parse_raw_record(RawRecord(source_type="auth_log", raw_text=line), reference_year=2026)
    assert ev.event_action == "ssh_login"
    assert ev.event_outcome == "failure"
    assert ev.user_name == "admin"
    assert ev.source_ip == "203.0.113.9"
    assert ev.source_port == 51001
    assert ev.host == "lab-vm-01"
    assert ev.timestamp_utc == datetime(2026, 11, 24, 10, 1, 1, tzinfo=UTC)


def test_parse_ssh_accepted_publickey() -> None:
    line = (
        "Nov 24 10:05:00 lab-vm-01 sshd[4250]: Accepted publickey for root "
        "from 198.51.100.44 port 55110 ssh2"
    )
    ev = parse_raw_record(RawRecord(source_type="auth_log", raw_text=line), reference_year=2026)
    assert ev.event_action == "ssh_login"
    assert ev.event_outcome == "success"
    assert ev.user_name == "root"
    assert ev.source_ip == "198.51.100.44"


def test_parse_sudo_and_user_management() -> None:
    sudo_line = (
        "Nov 24 10:04:02 lab-vm-01 sudo:    admin : TTY=pts/0 ; PWD=/home/admin ; "
        "USER=root ; COMMAND=/bin/bash"
    )
    ev_sudo = parse_raw_record(
        RawRecord(source_type="auth_log", raw_text=sudo_line), reference_year=2026
    )
    assert ev_sudo.event_action == "sudo_command"
    assert ev_sudo.user_name == "admin"
    assert "/bin/bash" in ev_sudo.message

    useradd_line = (
        "Nov 24 10:04:30 lab-vm-01 useradd[4200]: new user: name=backdoor, "
        "UID=1005, GID=1005, home=/home/backdoor, shell=/bin/bash"
    )
    ev_add = parse_raw_record(
        RawRecord(source_type="auth_log", raw_text=useradd_line), reference_year=2026
    )
    assert ev_add.event_action == "user_created"
    assert ev_add.user_name == "backdoor"

    usermod_line = "Nov 24 10:04:45 lab-vm-01 usermod[4201]: add 'backdoor' to group 'sudo'"
    ev_mod = parse_raw_record(
        RawRecord(source_type="auth_log", raw_text=usermod_line), reference_year=2026
    )
    assert ev_mod.event_action == "user_added_to_group"
    assert "group=sudo" in ev_mod.message


def test_timezone_normalization_and_year_rollover() -> None:
    plus_two = timezone(timedelta(hours=2))
    dt = normalize_syslog_timestamp(
        "Dec",
        "31",
        "23:30:00",
        reference_year=None,
        source_tz=plus_two,
        now_utc=datetime(2026, 1, 2, 1, 0, 0, tzinfo=UTC),
    )
    assert dt == datetime(2025, 12, 31, 21, 30, 0, tzinfo=UTC)


def test_malformed_and_oversized_lines_raise_parse_error() -> None:
    with pytest.raises(ParseError):
        parse_raw_record(RawRecord(source_type="auth_log", raw_text="not a valid log line"))

    oversized = "Nov 24 10:00:00 h sshd[1]: " + ("A" * (MAX_LINE_LENGTH + 50))
    with pytest.raises(ParseError):
        parse_raw_record(RawRecord(source_type="auth_log", raw_text=oversized))


def test_parse_web_auth_logs_combined_and_uvicorn() -> None:
    nginx_fail = (
        '203.0.113.9 - alice [24/Nov/2026:10:01:02 +0000] "POST /login HTTP/1.1" '
        '401 128 "-" "curl/8.5"'
    )
    ev1 = parse_raw_record(RawRecord(source_type="web_log", raw_text=nginx_fail, host="web-1"))
    assert ev1.event_action == "web_login"
    assert ev1.event_outcome == "failure"
    assert ev1.source_ip == "203.0.113.9"
    assert ev1.user_name == "alice"

    uvicorn_fail = '2026-11-24T10:01:05Z INFO: 198.51.100.22:51234 - "GET /api/alerts HTTP/1.1" 403'
    ev2 = parse_raw_record(RawRecord(source_type="web_log", raw_text=uvicorn_fail, host="api-1"))
    assert ev2.event_action == "web_login"
    assert ev2.event_outcome == "failure"
    assert ev2.source_ip == "198.51.100.22"
    assert ev2.source_port == 51234

    static_ok = '203.0.113.9 - - [24/Nov/2026:10:01:09 +0000] "GET /style.css HTTP/1.1" 200 1024'
    ev3 = parse_raw_record(RawRecord(source_type="web_log", raw_text=static_ok, host="web-1"))
    assert ev3.event_action == "web_request"
    assert ev3.event_outcome == "success"
