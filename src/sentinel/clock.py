"""The one source of wall-clock time.

Every module that needs "now" calls ``clock.now()`` through this module, so
tests can move time forward (one year, five years) without patching datetime.
"""

from __future__ import annotations

from datetime import UTC, datetime


def now() -> datetime:
    """Current time, timezone-aware UTC."""
    return datetime.now(UTC)
