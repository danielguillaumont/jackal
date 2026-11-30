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
    """Channels a Commission can authorize. `osint` covers passive recon against a target.

    `ai_agent` authorizes the Mirage harness (M9) against an AI-agent target; it is never a
    message-delivery channel, so Norman refuses it for campaigns.
    """

    osint = "osint"
    email = "email"
    sms = "sms"
    voice = "voice"
    web = "web"
    ai_agent = "ai_agent"


class TargetKind(StrEnum):
    person = "person"
    org = "org"
    # An AI agent under test (M9). Only the bundled demo agent has an adapter by default.
    ai_agent = "ai_agent"
