"""Time helpers. All timestamps are timezone-aware UTC (SQLModel's UTCDateTime enforces this)."""

from __future__ import annotations

from datetime import UTC, datetime


def utcnow() -> datetime:
    return datetime.now(UTC)


def to_utc(value: datetime) -> datetime:
    """Normalize to aware UTC; naive input is assumed to already be UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def get_now() -> datetime:
    """FastAPI dependency for "now"; tests override it to exercise time windows."""
    return utcnow()
