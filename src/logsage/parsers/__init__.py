"""Log parsers: convert raw log lines into normalized Event objects."""

from logsage.parsers.auth_parser import AuthLogParser
from logsage.parsers.base import Parser

__all__ = ["Parser", "AuthLogParser"]
