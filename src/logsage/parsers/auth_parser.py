"""Parser for Linux authentication logs (`/var/log/auth.log`).

Handles the classic BSD-syslog line format used by rsyslog on
Debian/Kali/Ubuntu:

    <Mon> <Day> <HH:MM:SS> <hostname> <process>[<pid>]: <message>

Example:

    Jan 15 10:30:00 kali-vm sshd[4321]: Failed password for admin \
from 192.168.1.50 port 51234 ssh2

Currently recognized message types:

- SSH: failed authentication (valid + invalid user), successful
  authentication, standalone "Invalid user" notices.
- sudo: command execution, authentication failure.
- Account lifecycle: `useradd` new-user creation.
- Password changes: `passwd` / `pam_unix(passwd:chauthtok)`.

Anything else with a recognizable syslog prefix but an unrecognized
message body still produces an `Event` with `event_type=UNKNOWN` and
whatever prefix fields (timestamp, hostname, service, pid) were
present — we never drop evidence, and we never invent fields the log
line didn't actually contain. Lines that don't even match the syslog
prefix are unparseable and yield `None`.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from ipaddress import ip_address
from typing import Any

from pydantic import ValidationError

from logsage.models import Event, EventResult, EventType, Protocol
from logsage.parsers.base import Parser

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# --- Syslog line prefix: timestamp, hostname, process[pid]:, message ---
_SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<month>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<process>[\w.\-/]+?)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)

# --- Message-body patterns, most specific first ---
_RE_FAILED_PASSWORD_INVALID_USER = re.compile(
    r"^Failed password for invalid user (?P<username>\S+) "
    r"from (?P<source_ip>\S+) port (?P<source_port>\d+)(?:\s+\S+)?$"
)
_RE_FAILED_PASSWORD = re.compile(
    r"^Failed password for (?P<username>\S+) "
    r"from (?P<source_ip>\S+) port (?P<source_port>\d+)(?:\s+\S+)?$"
)
_RE_INVALID_USER = re.compile(
    r"^Invalid user (?P<username>\S+) from (?P<source_ip>\S+)"
    r"(?:\s+port\s+(?P<source_port>\d+))?$"
)
_RE_ACCEPTED = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<username>\S+) "
    r"from (?P<source_ip>\S+) port (?P<source_port>\d+)(?:\s+\S+)?(?::.*)?$"
)
_RE_SUDO_COMMAND = re.compile(
    r"^(?P<sudo_user>\S+)\s*:\s*"
    r"(?:TTY=(?P<tty>\S+)\s*;\s*)?"
    r"PWD=(?P<pwd>\S+)\s*;\s*"
    r"USER=(?P<target_user>\S+)\s*;\s*"
    r"COMMAND=(?P<command>.+)$"
)
_RE_SUDO_AUTH_FAILURE_PREFIX = re.compile(
    r"^pam_unix\(sudo:auth\):\s*authentication failure;\s*(?P<rest>.*)$"
)
_RE_USERADD_NEW_USER = re.compile(
    r"^new user:\s*(?P<fields>.+)$"
)
_RE_PASSWORD_CHANGED = re.compile(
    r"^(?:pam_unix\(passwd:chauthtok\):\s*)?"
    r"password changed for (?P<username>\S+)$"
)

_KV_RE = re.compile(r"(\w+)=(\S*)")
_KV_COMMA_RE = re.compile(r"(\w+)=([^,]+)")


class AuthLogParser(Parser):
    """Parses `/var/log/auth.log`-style lines into normalized `Event`s.

    Classic syslog timestamps have no year, so a `default_year` is
    assumed for every line (defaulting to the current year at parser
    construction time). A simple heuristic corrects for year rollover:
    if the resulting timestamp would be more than a day in the future,
    we assume it actually belongs to the previous year (e.g. parsing a
    late-December log line in early January).
    """

    def __init__(self, default_year: int | None = None) -> None:
        self._default_year = default_year or datetime.now().year

    def parse_line(self, line: str) -> Event | None:
        line = line.rstrip("\n")
        if not line.strip():
            return None

        prefix_match = _SYSLOG_PREFIX_RE.match(line)
        if not prefix_match:
            return None

        timestamp = self._parse_timestamp(
            prefix_match.group("month"),
            prefix_match.group("day"),
            prefix_match.group("time"),
        )
        if timestamp is None:
            return None

        hostname = prefix_match.group("hostname")
        process = prefix_match.group("process")
        pid_str = prefix_match.group("pid")
        pid = int(pid_str) if pid_str else None
        message = prefix_match.group("message")

        common_fields: dict[str, Any] = {
            "timestamp": timestamp,
            "hostname": hostname,
            "service": process,
            "process": process,
            "pid": pid,
            "raw_message": line,
        }

        parsed_fields = self._parse_message(message)
        try:
            return Event(**common_fields, **parsed_fields)
        except ValidationError:
            # The prefix was well-formed but the extracted values didn't
            # satisfy the Event schema (e.g. a malformed IP slipped past
            # our regex). Prefer no Event over an incorrect one.
            return None

    # -- message-body dispatch -------------------------------------------------

    def _parse_message(self, message: str) -> dict[str, Any]:
        handlers = (
            self._try_failed_password_invalid_user,
            self._try_failed_password,
            self._try_invalid_user,
            self._try_accepted,
            self._try_sudo_command,
            self._try_sudo_auth_failure,
            self._try_useradd_new_user,
            self._try_password_changed,
        )
        for handler in handlers:
            result = handler(message)
            if result is not None:
                return result
        # Recognized prefix, unrecognized message: don't invent anything.
        return {"event_type": EventType.UNKNOWN}

    def _try_failed_password_invalid_user(self, message: str) -> dict[str, Any] | None:
        m = _RE_FAILED_PASSWORD_INVALID_USER.match(message)
        if not m:
            return None
        return {
            "event_type": EventType.AUTH_INVALID_USER,
            "result": EventResult.FAILURE,
            "protocol": Protocol.SSH,
            "username": m.group("username"),
            "source_ip": self._safe_ip(m.group("source_ip")),
            "source_port": int(m.group("source_port")),
            "metadata": {"invalid_user": True},
        }

    def _try_failed_password(self, message: str) -> dict[str, Any] | None:
        m = _RE_FAILED_PASSWORD.match(message)
        if not m:
            return None
        return {
            "event_type": EventType.AUTH_FAILURE,
            "result": EventResult.FAILURE,
            "protocol": Protocol.SSH,
            "username": m.group("username"),
            "source_ip": self._safe_ip(m.group("source_ip")),
            "source_port": int(m.group("source_port")),
        }

    def _try_invalid_user(self, message: str) -> dict[str, Any] | None:
        m = _RE_INVALID_USER.match(message)
        if not m:
            return None
        port = m.group("source_port")
        return {
            "event_type": EventType.AUTH_INVALID_USER,
            "result": EventResult.FAILURE,
            "protocol": Protocol.SSH,
            "username": m.group("username"),
            "source_ip": self._safe_ip(m.group("source_ip")),
            "source_port": int(port) if port else None,
            "metadata": {"invalid_user": True},
        }

    def _try_accepted(self, message: str) -> dict[str, Any] | None:
        m = _RE_ACCEPTED.match(message)
        if not m:
            return None
        return {
            "event_type": EventType.AUTH_SUCCESS,
            "result": EventResult.SUCCESS,
            "protocol": Protocol.SSH,
            "username": m.group("username"),
            "source_ip": self._safe_ip(m.group("source_ip")),
            "source_port": int(m.group("source_port")),
            "metadata": {"auth_method": m.group("method")},
        }

    def _try_sudo_command(self, message: str) -> dict[str, Any] | None:
        m = _RE_SUDO_COMMAND.match(message)
        if not m:
            return None
        return {
            "event_type": EventType.PRIVILEGED_COMMAND,
            "result": EventResult.SUCCESS,
            "protocol": Protocol.LOCAL,
            "username": m.group("sudo_user"),
            "destination": m.group("command"),
            "metadata": {
                "target_user": m.group("target_user"),
                "tty": m.group("tty"),
                "pwd": m.group("pwd"),
            },
        }

    def _try_sudo_auth_failure(self, message: str) -> dict[str, Any] | None:
        m = _RE_SUDO_AUTH_FAILURE_PREFIX.match(message)
        if not m:
            return None
        kv = dict(_KV_RE.findall(m.group("rest")))
        username = kv.get("user") or kv.get("ruser") or kv.get("logname") or None
        username = username or None  # normalize "" to None
        rhost = kv.get("rhost") or None
        return {
            "event_type": EventType.PRIVILEGE_ESCALATION_FAILURE,
            "result": EventResult.FAILURE,
            "protocol": Protocol.LOCAL,
            "username": username,
            "source_ip": self._safe_ip(rhost) if rhost else None,
            "metadata": {k: v for k, v in kv.items() if v},
        }

    def _try_useradd_new_user(self, message: str) -> dict[str, Any] | None:
        m = _RE_USERADD_NEW_USER.match(message)
        if not m:
            return None
        kv = dict(_KV_COMMA_RE.findall(m.group("fields")))
        username = kv.get("name")
        return {
            "event_type": EventType.ACCOUNT_CREATED,
            "result": EventResult.SUCCESS,
            "protocol": Protocol.LOCAL,
            "username": username,
            "metadata": {k: v for k, v in kv.items() if k != "name"},
        }

    def _try_password_changed(self, message: str) -> dict[str, Any] | None:
        m = _RE_PASSWORD_CHANGED.match(message)
        if not m:
            return None
        return {
            "event_type": EventType.PASSWORD_CHANGED,
            "result": EventResult.SUCCESS,
            "protocol": Protocol.LOCAL,
            "username": m.group("username"),
        }

    # -- helpers -----------------------------------------------------------

    def _parse_timestamp(self, month_str: str, day_str: str, time_str: str) -> datetime | None:
        month = _MONTHS.get(month_str)
        if month is None:
            return None
        try:
            day = int(day_str)
            hour, minute, second = (int(part) for part in time_str.split(":"))
            timestamp = datetime(self._default_year, month, day, hour, minute, second)
        except ValueError:
            return None

        # Year-rollover heuristic: a log line claiming to be more than a
        # day in the future almost certainly belongs to the previous year
        # (e.g. parsing a Dec 31 line with default_year=<this year> in
        # early January).
        if timestamp - datetime.now() > timedelta(days=1):
            try:
                timestamp = timestamp.replace(year=self._default_year - 1)
            except ValueError:
                return None

        return timestamp

    @staticmethod
    def _safe_ip(value: str | None) -> str | None:
        """Return `value` only if it's a syntactically valid IP address.

        Returning an invalid string here would just cause Event's own
        validation to reject it later, but checking here lets us make a
        clean decision (e.g. treat an unparseable "source" as absent
        rather than failing the whole line) in future extensions.
        """
        if not value:
            return None
        try:
            ip_address(value)
        except ValueError:
            return None
        return value
