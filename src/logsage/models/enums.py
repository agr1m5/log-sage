"""Enumerations used by the normalized Event model.

These are intentionally generic Linux *security* event categories —
not SSH-specific — so the same Event model can later represent sudo,
account-management, cron, PAM, or other auth-adjacent activity without
changing the schema. Parsers (Phase 3+) are responsible for mapping
service-specific log lines onto these categories.
"""

from __future__ import annotations

from enum import Enum


class EventType(str, Enum):
    """High-level category of a normalized security event."""

    # Authentication
    AUTH_SUCCESS = "authentication_success"
    AUTH_FAILURE = "authentication_failure"
    AUTH_INVALID_USER = "authentication_invalid_user"

    # Session lifecycle
    SESSION_OPENED = "session_opened"
    SESSION_CLOSED = "session_closed"

    # Privilege escalation
    PRIVILEGE_ESCALATION = "privilege_escalation"
    PRIVILEGE_ESCALATION_FAILURE = "privilege_escalation_failure"
    PRIVILEGED_COMMAND = "privileged_command"

    # Account management
    ACCOUNT_CREATED = "account_created"
    ACCOUNT_DELETED = "account_deleted"
    ACCOUNT_MODIFIED = "account_modified"
    PASSWORD_CHANGED = "password_changed"

    # Fallback for anything not yet classified
    UNKNOWN = "unknown"


class EventResult(str, Enum):
    """Outcome of the action described by the event, when known."""

    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class Protocol(str, Enum):
    """Network/service protocol associated with the event, when relevant."""

    SSH = "ssh"
    LOCAL = "local"  # e.g. sudo, su, local console
    UNKNOWN = "unknown"
