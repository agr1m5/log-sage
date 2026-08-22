"""Base parser interface.

Every log-format parser (auth.log, syslog, kern.log, Apache, Nginx,
firewall logs, ...) implements this interface. Downstream code
(collectors, detection, correlation) only ever depends on this
contract — never on a specific parser implementation.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Iterable

from logsage.models import Event


class Parser(ABC):
    """Converts raw log lines into normalized `Event` objects.

    Implementations must never raise on malformed input — a line that
    can't be confidently parsed should result in `None`, not an
    exception. Callers (collectors, CLI) rely on this to process large,
    messy real-world log files without crashing on the first bad line.
    """

    @abstractmethod
    def parse_line(self, line: str) -> Event | None:
        """Parse a single raw log line.

        Returns an `Event` if the line was successfully (even if only
        partially) understood, or `None` if the line is blank,
        malformed, or otherwise not parseable. Never invents field
        values that aren't actually present in the log line.
        """
        raise NotImplementedError

    def parse_lines(self, lines: Iterable[str]) -> list[Event]:
        """Parse many lines, silently skipping any that return None."""
        events: list[Event] = []
        for line in lines:
            event = self.parse_line(line)
            if event is not None:
                events.append(event)
        return events
