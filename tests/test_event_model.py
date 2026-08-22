"""Phase 2 tests: the normalized Event model."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from logsage.models import Event, EventResult, EventType, Protocol, Severity


# ---------------------------------------------------------------------
# Valid events
# ---------------------------------------------------------------------


def test_minimal_valid_event_only_required_fields():
    """raw_message and timestamp are the only truly required fields."""
    event = Event(
        timestamp=datetime(2026, 1, 15, 10, 30, 0),
        raw_message="Jan 15 10:30:00 host sshd[1234]: some log line",
    )
    assert event.raw_message.startswith("Jan 15")
    assert event.event_type == EventType.UNKNOWN
    assert event.result == EventResult.UNKNOWN
    assert event.protocol == Protocol.UNKNOWN
    assert event.hostname is None
    assert event.metadata == {}


def test_full_valid_ssh_failure_event():
    event = Event(
        timestamp=datetime(2026, 1, 15, 10, 30, 0, tzinfo=timezone.utc),
        hostname="kali-vm",
        service="sshd",
        process="sshd",
        pid=4321,
        event_type=EventType.AUTH_FAILURE,
        result=EventResult.FAILURE,
        protocol=Protocol.SSH,
        username="admin",
        source_ip="192.168.1.50",
        source_port=51234,
        raw_message=(
            "Jan 15 10:30:00 kali-vm sshd[4321]: Failed password for "
            "admin from 192.168.1.50 port 51234 ssh2"
        ),
        metadata={"auth_method": "password"},
    )
    assert event.username == "admin"
    assert str(event.source_ip) == "192.168.1.50"
    assert event.source_port == 51234
    assert event.metadata["auth_method"] == "password"


def test_event_supports_non_ssh_service_without_coupling():
    """The model must represent non-SSH security events cleanly, e.g. sudo."""
    event = Event(
        timestamp=datetime(2026, 1, 15, 11, 0, 0),
        service="sudo",
        process="sudo",
        username="alice",
        event_type=EventType.PRIVILEGE_ESCALATION,
        result=EventResult.SUCCESS,
        protocol=Protocol.LOCAL,
        destination="/usr/bin/apt-get",
        raw_message="Jan 15 11:00:00 host sudo: alice : COMMAND=/usr/bin/apt-get update",
    )
    assert event.protocol == Protocol.LOCAL
    assert event.source_ip is None
    assert event.destination == "/usr/bin/apt-get"


def test_event_accepts_ipv6_source_ip():
    event = Event(
        timestamp=datetime(2026, 1, 15, 12, 0, 0),
        source_ip="2001:db8::1",
        raw_message="log line with ipv6 source",
    )
    assert str(event.source_ip) == "2001:db8::1"


def test_event_type_and_result_accept_plain_string_values():
    """Callers (e.g. parsers) can pass raw string values, not just enum members."""
    event = Event(
        timestamp=datetime(2026, 1, 15, 10, 0, 0),
        event_type="authentication_success",
        result="success",
        raw_message="log line",
    )
    assert event.event_type == EventType.AUTH_SUCCESS
    assert event.result == EventResult.SUCCESS


# ---------------------------------------------------------------------
# Missing optional fields
# ---------------------------------------------------------------------


def test_all_optional_fields_can_be_omitted():
    event = Event(
        timestamp=datetime(2026, 1, 15, 10, 0, 0),
        raw_message="log line",
    )
    for field in (
        "hostname",
        "service",
        "process",
        "pid",
        "username",
        "source_ip",
        "source_port",
        "destination",
    ):
        assert getattr(event, field) is None


def test_blank_string_fields_normalize_to_none():
    """Whitespace-only optional strings should become None, not ''."""
    event = Event(
        timestamp=datetime(2026, 1, 15, 10, 0, 0),
        hostname="   ",
        username="",
        raw_message="log line",
    )
    assert event.hostname is None
    assert event.username is None


# ---------------------------------------------------------------------
# Invalid values
# ---------------------------------------------------------------------


def test_missing_raw_message_raises():
    with pytest.raises(ValidationError):
        Event(timestamp=datetime(2026, 1, 15, 10, 0, 0))


def test_blank_raw_message_raises():
    with pytest.raises(ValidationError):
        Event(timestamp=datetime(2026, 1, 15, 10, 0, 0), raw_message="   ")


def test_missing_timestamp_raises():
    with pytest.raises(ValidationError):
        Event(raw_message="log line")


def test_invalid_source_ip_raises():
    with pytest.raises(ValidationError):
        Event(
            timestamp=datetime(2026, 1, 15, 10, 0, 0),
            source_ip="not-an-ip-address",
            raw_message="log line",
        )


def test_invalid_source_port_out_of_range_raises():
    with pytest.raises(ValidationError):
        Event(
            timestamp=datetime(2026, 1, 15, 10, 0, 0),
            source_port=70000,
            raw_message="log line",
        )


def test_negative_pid_raises():
    with pytest.raises(ValidationError):
        Event(
            timestamp=datetime(2026, 1, 15, 10, 0, 0),
            pid=-1,
            raw_message="log line",
        )


def test_invalid_event_type_raises():
    with pytest.raises(ValidationError):
        Event(
            timestamp=datetime(2026, 1, 15, 10, 0, 0),
            event_type="not_a_real_event_type",
            raw_message="log line",
        )


def test_unknown_field_rejected():
    """extra='forbid' — typo'd fields should fail loudly, not vanish."""
    with pytest.raises(ValidationError):
        Event(
            timestamp=datetime(2026, 1, 15, 10, 0, 0),
            raw_message="log line",
            usernmae="typo",  # noqa: intentional typo for the test
        )


# ---------------------------------------------------------------------
# Serialization
# ---------------------------------------------------------------------


def test_model_dump_produces_plain_dict():
    event = Event(
        timestamp=datetime(2026, 1, 15, 10, 30, 0),
        event_type=EventType.AUTH_FAILURE,
        source_ip="192.168.1.50",
        raw_message="log line",
    )
    data = event.model_dump()
    assert isinstance(data, dict)
    assert data["event_type"] == EventType.AUTH_FAILURE
    assert str(data["source_ip"]) == "192.168.1.50"


def test_model_dump_json_mode_is_fully_json_safe():
    event = Event(
        timestamp=datetime(2026, 1, 15, 10, 30, 0, tzinfo=timezone.utc),
        event_type=EventType.AUTH_FAILURE,
        result=EventResult.FAILURE,
        source_ip="192.168.1.50",
        raw_message="log line",
    )
    data = event.model_dump(mode="json")
    # Must be trivially JSON-serializable with no custom encoder.
    serialized = json.dumps(data)
    assert isinstance(serialized, str)
    assert data["event_type"] == "authentication_failure"
    assert data["result"] == "failure"
    assert data["source_ip"] == "192.168.1.50"
    assert isinstance(data["timestamp"], str)


def test_round_trip_serialization_via_model_validate_json():
    original = Event(
        timestamp=datetime(2026, 1, 15, 10, 30, 0, tzinfo=timezone.utc),
        hostname="kali-vm",
        event_type=EventType.PRIVILEGE_ESCALATION,
        username="alice",
        raw_message="log line",
        metadata={"tty": "pts/0"},
    )
    json_str = original.model_dump_json()
    restored = Event.model_validate_json(json_str)
    assert restored == original


# ---------------------------------------------------------------------
# Timestamp handling
# ---------------------------------------------------------------------


def test_naive_timestamp_is_accepted():
    """Classic syslog format has no timezone info — must not be rejected."""
    event = Event(
        timestamp=datetime(2026, 1, 15, 10, 30, 0),
        raw_message="log line",
    )
    assert event.timestamp.tzinfo is None


def test_timezone_aware_timestamp_is_preserved():
    event = Event(
        timestamp=datetime(2026, 1, 15, 10, 30, 0, tzinfo=timezone.utc),
        raw_message="log line",
    )
    assert event.timestamp.tzinfo is not None
    assert event.timestamp.utcoffset().total_seconds() == 0


def test_timestamp_from_iso_string_is_parsed():
    event = Event(
        timestamp="2026-01-15T10:30:00Z",
        raw_message="log line",
    )
    assert event.timestamp.year == 2026
    assert event.timestamp.month == 1
    assert event.timestamp.day == 15


def test_invalid_timestamp_string_raises():
    with pytest.raises(ValidationError):
        Event(timestamp="not-a-timestamp", raw_message="log line")


# ---------------------------------------------------------------------
# Severity enum sanity (small, but Phase 2 introduces it)
# ---------------------------------------------------------------------


def test_severity_ordering():
    assert Severity.NORMAL < Severity.LOW < Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL


def test_severity_str_is_readable_name():
    assert str(Severity.HIGH) == "HIGH"
