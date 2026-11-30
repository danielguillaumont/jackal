"""Shared schema helpers for API boundaries."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

from pydantic import AfterValidator, PlainSerializer

from app.core.clock import to_utc


def _iso_z(value: datetime) -> str:
    return to_utc(value).isoformat().replace("+00:00", "Z")


# Outbound: UTC values are emitted with an explicit "Z".
UTCDatetime = Annotated[datetime, PlainSerializer(_iso_z, return_type=str)]

# Inbound: aware or naive timestamps are normalized to aware UTC.
InputDatetime = Annotated[datetime, AfterValidator(to_utc)]
