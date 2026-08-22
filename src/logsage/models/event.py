"""The normalized Event model.

Every parser (Phase 3+), regardless of source log format, produces
`Event` instances. This is the single schema the rest of the pipeline
(detection, correlation, scoring, explanation) depends on — nothing
downstream should ever touch raw log text directly.

Design goals:
- Generic enough to represent SSH, sudo, account-management, and future
  Linux security event sources without schema changes (see EventType).
- Not every field is present for every event — most fields are optional,
  since e.g. a `password_changed` event has no source_ip, and a local
  `sudo` event has no network port.
- `raw_message` is required: every Event must trace back to real
  evidence from the original log. LogSage never invents facts, so we
  never construct an Event without the source text that justifies it.
"""

from __future__ import annotations

from datetime import datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Annotated, Any, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator

from logsage.models.enums import EventResult, EventType, Protocol

IPAddress = Annotated[Union[IPv4Address, IPv6Address], Field()]


class Event(BaseModel):
    """A single normalized security-relevant log event."""

    model_config = ConfigDict(
        # Reject unexpected fields rather than silently dropping them —
        # a typo'd field name should fail loudly, not vanish.
        extra="forbid",
        # Allow constructing from enum *values* (e.g. "authentication_failure")
        # as well as the enum members themselves.
        use_enum_values=False,
    )

    # --- When ---
    timestamp: datetime
    """When the event occurred. Naive datetimes are accepted (many syslog
    formats have no timezone/year info) but callers should attach a
    timezone during parsing whenever the source format allows it."""

    # --- Where ---
    hostname: str | None = None
    service: str | None = None
    """The originating service/daemon, e.g. 'sshd', 'sudo', 'systemd-logind'."""
    process: str | None = None
    """Process name as it appears in the log, if different from `service`."""
    pid: int | None = Field(default=None, gt=0)

    # --- What ---
    event_type: EventType = EventType.UNKNOWN
    result: EventResult = EventResult.UNKNOWN
    protocol: Protocol = Protocol.UNKNOWN

    # --- Who / from where ---
    username: str | None = None
    source_ip: IPAddress | None = None
    source_port: int | None = Field(default=None, ge=1, le=65535)
    destination: str | None = None
    """Destination host, service, or resource, when meaningful (e.g. target
    of a privileged command). Free text — no fixed schema at this stage."""

    # --- Evidence ---
    raw_message: str = Field(min_length=1)
    """The original log line this event was derived from. Required —
    every Event must be traceable to real evidence."""
    metadata: dict[str, Any] = Field(default_factory=dict)
    """Free-form extra fields a specific parser may want to attach
    (e.g. auth method, TTY) without requiring a schema change here."""

    @field_validator("hostname", "service", "process", "username", "destination", mode="before")
    @classmethod
    def _empty_string_to_none(cls, value: Any) -> Any:
        """Treat blank/whitespace-only strings as absent rather than "" ."""
        if isinstance(value, str):
            stripped = value.strip()
            return stripped or None
        return value

    @field_validator("raw_message")
    @classmethod
    def _raw_message_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("raw_message must not be blank")
        return value
