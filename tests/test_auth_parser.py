"""Phase 3 tests: AuthLogParser."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest

from logsage.models import EventResult, EventType, Protocol
from logsage.parsers import AuthLogParser

FIXTURES_DIR = Path(__file__).parent / "fixtures"
SAMPLE_LOGS_DIR = Path(__file__).parent.parent / "sample_logs"


@pytest.fixture
def parser() -> AuthLogParser:
    # Fix the assumed year so tests are deterministic regardless of
    # when they're actually run.
    return AuthLogParser(default_year=2026)


def _lines(path: Path) -> list[str]:
    return path.read_text().splitlines()


# ---------------------------------------------------------------------
# SSH: failed authentication (valid user)
# ---------------------------------------------------------------------


def test_ssh_failed_password_valid_user(parser: AuthLogParser):
    line = "Jan 15 10:30:00 kali-vm sshd[4321]: Failed password for admin from 192.168.1.50 port 51234 ssh2"
    event = parser.parse_line(line)

    assert event is not None
    assert event.event_type == EventType.AUTH_FAILURE
    assert event.result == EventResult.FAILURE
    assert event.protocol == Protocol.SSH
    assert event.username == "admin"
    assert str(event.source_ip) == "192.168.1.50"
    assert event.source_port == 51234
    assert event.service == "sshd"
    assert event.process == "sshd"
    assert event.pid == 4321
    assert event.hostname == "kali-vm"
    assert event.timestamp == datetime(2026, 1, 15, 10, 30, 0)
    assert event.raw_message == line


# ---------------------------------------------------------------------
# SSH: invalid user
# ---------------------------------------------------------------------


def test_ssh_failed_password_invalid_user(parser: AuthLogParser):
    line = (
        "Jan 15 10:30:01 kali-vm sshd[4322]: Failed password for invalid user "
        "root from 192.168.1.50 port 51235 ssh2"
    )
    event = parser.parse_line(line)

    assert event is not None
    assert event.event_type == EventType.AUTH_INVALID_USER
    assert event.result == EventResult.FAILURE
    assert event.username == "root"
    assert str(event.source_ip) == "192.168.1.50"
    assert event.source_port == 51235
    assert event.metadata.get("invalid_user") is True


def test_ssh_standalone_invalid_user_notice(parser: AuthLogParser):
    line = "Jan 15 10:30:01 kali-vm sshd[4322]: Invalid user root from 192.168.1.50 port 51235"
    event = parser.parse_line(line)

    assert event is not None
    assert event.event_type == EventType.AUTH_INVALID_USER
    assert event.username == "root"
    assert str(event.source_ip) == "192.168.1.50"
    assert event.source_port == 51235


def test_ssh_standalone_invalid_user_notice_without_port(parser: AuthLogParser):
    """Older sshd versions may omit the port on this specific message."""
    line = "Jan 15 10:30:01 kali-vm sshd[4322]: Invalid user root from 192.168.1.50"
    event = parser.parse_line(line)

    assert event is not None
    assert event.event_type == EventType.AUTH_INVALID_USER
    assert event.source_port is None


# ---------------------------------------------------------------------
# SSH: successful authentication
# ---------------------------------------------------------------------


def test_ssh_accepted_password(parser: AuthLogParser):
    line = "Jan 15 10:31:00 kali-vm sshd[4400]: Accepted password for admin from 192.168.1.50 port 51236 ssh2"
    event = parser.parse_line(line)

    assert event is not None
    assert event.event_type == EventType.AUTH_SUCCESS
    assert event.result == EventResult.SUCCESS
    assert event.protocol == Protocol.SSH
    assert event.username == "admin"
    assert str(event.source_ip) == "192.168.1.50"
    assert event.source_port == 51236
    assert event.metadata.get("auth_method") == "password"


def test_ssh_accepted_publickey_with_fingerprint_suffix(parser: AuthLogParser):
    line = (
        "Jan 15 08:12:03 kali-vm sshd[1001]: Accepted publickey for alice "
        "from 10.0.0.5 port 52344 ssh2: RSA SHA256:abcd1234efgh5678"
    )
    event = parser.parse_line(line)

    assert event is not None
    assert event.event_type == EventType.AUTH_SUCCESS
    assert event.username == "alice"
    assert str(event.source_ip) == "10.0.0.5"
    assert event.metadata.get("auth_method") == "publickey"


# ---------------------------------------------------------------------
# sudo: command execution
# ---------------------------------------------------------------------


def test_sudo_command_execution(parser: AuthLogParser):
    line = (
        "Jan 15 09:45:22 kali-vm sudo:   alice : TTY=pts/0 ; PWD=/home/alice ; "
        "USER=root ; COMMAND=/usr/bin/apt-get update"
    )
    event = parser.parse_line(line)

    assert event is not None
    assert event.event_type == EventType.PRIVILEGED_COMMAND
    assert event.result == EventResult.SUCCESS
    assert event.protocol == Protocol.LOCAL
    assert event.username == "alice"
    assert event.destination == "/usr/bin/apt-get update"
    assert event.metadata.get("target_user") == "root"
    assert event.metadata.get("tty") == "pts/0"
    assert event.source_ip is None


# ---------------------------------------------------------------------
# sudo: authentication failure
# ---------------------------------------------------------------------


def test_sudo_authentication_failure(parser: AuthLogParser):
    line = (
        "Jan 18 09:05:00 kali-vm sudo: pam_unix(sudo:auth): authentication "
        "failure; logname=mallory uid=1002 euid=0 tty=/dev/pts/2 "
        "ruser=mallory rhost=  user=mallory"
    )
    event = parser.parse_line(line)

    assert event is not None
    assert event.event_type == EventType.PRIVILEGE_ESCALATION_FAILURE
    assert event.result == EventResult.FAILURE
    assert event.protocol == Protocol.LOCAL
    assert event.username == "mallory"
    assert event.source_ip is None  # rhost was blank
    assert event.metadata.get("uid") == "1002"


# ---------------------------------------------------------------------
# Account lifecycle: user creation
# ---------------------------------------------------------------------


def test_useradd_new_user(parser: AuthLogParser):
    line = (
        "Jan 15 14:05:33 kali-vm useradd[1300]: new user: name=charlie, "
        "UID=1002, GID=1002, home=/home/charlie, shell=/bin/bash"
    )
    event = parser.parse_line(line)

    assert event is not None
    assert event.event_type == EventType.ACCOUNT_CREATED
    assert event.result == EventResult.SUCCESS
    assert event.username == "charlie"
    assert event.metadata.get("UID") == "1002"
    assert event.metadata.get("home") == "/home/charlie"


# ---------------------------------------------------------------------
# Password changes
# ---------------------------------------------------------------------


def test_password_changed_via_pam(parser: AuthLogParser):
    line = "Jan 15 12:30:00 kali-vm passwd[1200]: pam_unix(passwd:chauthtok): password changed for bob"
    event = parser.parse_line(line)

    assert event is not None
    assert event.event_type == EventType.PASSWORD_CHANGED
    assert event.result == EventResult.SUCCESS
    assert event.username == "bob"


def test_password_changed_plain(parser: AuthLogParser):
    line = "Jan 15 12:30:00 kali-vm passwd[1200]: password changed for bob"
    event = parser.parse_line(line)

    assert event is not None
    assert event.event_type == EventType.PASSWORD_CHANGED
    assert event.username == "bob"


# ---------------------------------------------------------------------
# Recognized prefix, unrecognized message -> UNKNOWN, no invented data
# ---------------------------------------------------------------------


def test_unrecognized_message_yields_unknown_event_not_none(parser: AuthLogParser):
    line = "Jan 15 08:12:10 kali-vm sshd[1001]: pam_unix(sshd:session): session opened for user alice(uid=1000) by (uid=0)"
    event = parser.parse_line(line)

    assert event is not None
    assert event.event_type == EventType.UNKNOWN
    assert event.hostname == "kali-vm"
    assert event.service == "sshd"
    assert event.pid == 1001
    assert event.raw_message == line
    # Must NOT invent a username/ip from a message it didn't actually parse.
    assert event.username is None
    assert event.source_ip is None


# ---------------------------------------------------------------------
# Malformed / unparseable lines -> None, never raises
# ---------------------------------------------------------------------


def test_empty_line_returns_none(parser: AuthLogParser):
    assert parser.parse_line("") is None


def test_whitespace_only_line_returns_none(parser: AuthLogParser):
    assert parser.parse_line("   \t  ") is None


@pytest.mark.parametrize(
    "line",
    [
        "this is not a syslog line at all",
        "12345",
        "Jan 15 kali-vm sshd[1234]: missing time field",
        "Jan 15 10:30:00 kali-vm",
        "Jan 99 10:30:00 kali-vm sshd[1234]: invalid day of month",
        "Jan 15 25:99:99 kali-vm sshd[1234]: invalid time of day",
    ],
)
def test_malformed_lines_return_none_not_raise(parser: AuthLogParser, line: str):
    # Must not raise under any circumstances.
    assert parser.parse_line(line) is None


def test_malformed_fixture_file_all_lines_unparseable(parser: AuthLogParser):
    lines = _lines(FIXTURES_DIR / "malformed.log")
    events = parser.parse_lines(lines)
    assert events == []


def test_empty_fixture_file_produces_no_events(parser: AuthLogParser):
    lines = _lines(FIXTURES_DIR / "empty.log")
    events = parser.parse_lines(lines)
    assert events == []


def test_blank_lines_fixture_produces_no_events(parser: AuthLogParser):
    lines = _lines(FIXTURES_DIR / "blank_lines.log")
    events = parser.parse_lines(lines)
    assert events == []


# ---------------------------------------------------------------------
# Timestamp handling
# ---------------------------------------------------------------------


def test_single_digit_day_with_double_space(parser: AuthLogParser):
    """Classic syslog pads single-digit days with an extra space: 'Jan  5'."""
    line = "Jan  5 09:00:00 kali-vm sshd[1]: Accepted password for bob from 10.0.0.1 port 1000 ssh2"
    event = parser.parse_line(line)

    assert event is not None
    assert event.timestamp.day == 5
    assert event.timestamp.month == 1


def test_default_year_is_applied(parser: AuthLogParser):
    line = "Mar 3 00:00:00 kali-vm sshd[1]: Accepted password for bob from 10.0.0.1 port 1000 ssh2"
    event = parser.parse_line(line)

    assert event is not None
    assert event.timestamp.year == 2026


def test_year_rollover_heuristic():
    """A log line more than a day in the future is assumed to be last year."""
    # default_year is the current (real) year; a Dec 31 line should not
    # be interpreted as being in the future.
    current_year_parser = AuthLogParser()
    line = "Dec 31 23:59:59 kali-vm sshd[1]: Accepted password for bob from 10.0.0.1 port 1000 ssh2"
    event = current_year_parser.parse_line(line)

    assert event is not None
    assert event.timestamp <= datetime.now()


# ---------------------------------------------------------------------
# Fixture files: end-to-end parsing counts
# ---------------------------------------------------------------------


def test_normal_auth_log_fixture_parses_without_error(parser: AuthLogParser):
    lines = _lines(SAMPLE_LOGS_DIR / "normal_auth.log")
    events = parser.parse_lines(lines)
    # Every non-blank line has a valid syslog prefix, so every line
    # should yield an Event (even if some are UNKNOWN).
    assert len(events) == len([l for l in lines if l.strip()])


def test_failed_login_fixture_all_failures(parser: AuthLogParser):
    lines = _lines(SAMPLE_LOGS_DIR / "failed_login.log")
    events = parser.parse_lines(lines)
    assert len(events) == 6
    assert all(e.result == EventResult.FAILURE for e in events)
    assert all(str(e.source_ip) == "203.0.113.7" for e in events)


def test_brute_force_fixture_counts_and_final_success(parser: AuthLogParser):
    lines = _lines(SAMPLE_LOGS_DIR / "brute_force.log")
    events = parser.parse_lines(lines)

    failures = [e for e in events if e.event_type == EventType.AUTH_FAILURE]
    successes = [e for e in events if e.event_type == EventType.AUTH_SUCCESS]

    assert len(failures) == 17
    assert len(successes) == 1
    assert successes[0].username == "admin"
    assert all(str(e.source_ip) == "192.168.1.50" for e in failures + successes)


def test_sudo_activity_fixture_mixed_outcomes(parser: AuthLogParser):
    lines = _lines(SAMPLE_LOGS_DIR / "sudo_activity.log")
    events = parser.parse_lines(lines)

    commands = [e for e in events if e.event_type == EventType.PRIVILEGED_COMMAND]
    failures = [e for e in events if e.event_type == EventType.PRIVILEGE_ESCALATION_FAILURE]

    assert len(commands) == 3
    assert len(failures) == 2
    assert {e.username for e in commands} == {"bob", "mallory"}
    assert all(e.username == "mallory" for e in failures)


# ---------------------------------------------------------------------
# parse_lines skips unparseable lines without raising
# ---------------------------------------------------------------------


def test_parse_lines_skips_bad_lines_amid_good_ones(parser: AuthLogParser):
    lines = [
        "Jan 15 10:30:00 kali-vm sshd[1]: Accepted password for bob from 10.0.0.1 port 1000 ssh2",
        "not a valid line",
        "",
        "Jan 15 10:31:00 kali-vm sshd[2]: Failed password for eve from 10.0.0.2 port 1001 ssh2",
    ]
    events = parser.parse_lines(lines)
    assert len(events) == 2
    assert events[0].username == "bob"
    assert events[1].username == "eve"
