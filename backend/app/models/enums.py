"""Shared enumerations. Member names equal their values so they persist legibly."""

from enum import StrEnum


class Role(StrEnum):
    operator = "operator"
    lead = "lead"
    client_observer = "client_observer"


class EngagementStatus(StrEnum):
    active = "active"
    closed = "closed"


class CommissionStatus(StrEnum):
    draft = "draft"
    active = "active"
    revoked = "revoked"


class Channel(StrEnum):
    """Channels a Commission can authorize. `osint` covers passive recon against a target."""

    osint = "osint"
    email = "email"
    sms = "sms"
    voice = "voice"
    web = "web"


class TargetKind(StrEnum):
    person = "person"
    org = "org"
