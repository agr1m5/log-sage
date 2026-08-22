"""Severity levels for security findings.

Only the enum lives here in Phase 2. The scoring logic that decides
*which* severity a given finding gets is implemented in Phase 9
(`detection/` + a future `severity.py` scorer) — this module just
defines the ordered vocabulary everything else agrees on.
"""

from __future__ import annotations

from enum import IntEnum


class Severity(IntEnum):
    """Ordered severity levels, low to high.

    IntEnum so severities can be compared/sorted directly
    (e.g. `Severity.HIGH > Severity.LOW`) while still printing as
    readable names.
    """

    NORMAL = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name
