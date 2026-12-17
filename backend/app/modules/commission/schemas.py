from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, model_validator

from app.core.schemas import InputDatetime, UTCDatetime
from app.models.enums import Channel, CommissionStatus, EngagementStatus, Role, TargetKind

# --- auth ------------------------------------------------------------------


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str


class UserRead(BaseModel):
    id: int
    email: str
    display_name: str
    role: Role
    # False for SSO-only accounts: they step up through the IdP, not a password prompt.
    local_password: bool = True


class TokenResponse(BaseModel):
    # None for a cookie session: the token is in an HttpOnly cookie, not the body.
    access_token: str | None
    token_type: str = "bearer"
    user: UserRead


# --- engagements & targets -------------------------------------------------


class EngagementCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    client_name: str = Field(min_length=1, max_length=200)


class EngagementRead(BaseModel):
    id: int
    name: str
    client_name: str
    status: EngagementStatus
    created_at: UTCDatetime
    closed_at: UTCDatetime | None


class TargetCreate(BaseModel):
    kind: TargetKind = TargetKind.person
    name: str = Field(min_length=1, max_length=200)
    org: str = ""
    attributes: dict[str, Any] = Field(default_factory=dict)


class TargetRead(BaseModel):
    id: int
    engagement_id: int
    kind: TargetKind
    name: str
    org: str
    attributes: dict[str, Any]


# --- commissions -----------------------------------------------------------


class CommissionCreate(BaseModel):
    scope: dict[str, Any] = Field(
        default_factory=dict,
        description="Free-form scope statement, e.g. {'summary': ..., 'exclusions': [...]}",
    )
    roe_text: str = Field(min_length=1, description="Rules of engagement as agreed with the client")
    allowlist: list[int] = Field(min_length=1, description="Target ids that are in scope")
    channels: list[Channel] = Field(min_length=1)
    valid_from: InputDatetime
    valid_to: InputDatetime

    @model_validator(mode="after")
    def _window(self) -> CommissionCreate:
        if self.valid_to <= self.valid_from:
            raise ValueError("valid_to must be after valid_from")
        return self


class KillSwitchRequest(BaseModel):
    engaged: bool


class CommissionRead(BaseModel):
    id: int
    engagement_id: int
    scope: dict[str, Any]
    roe_text: str
    allowlist: list[int]
    channels: list[Channel]
    valid_from: UTCDatetime
    valid_to: UTCDatetime
    drafted_by: int | None
    drafted_by_name: str | None
    signed_by: int | None
    signed_by_name: str | None
    signed_at: UTCDatetime | None
    signature_hash: str | None
    signature_valid: bool
    kill_switch_engaged: bool
    status: CommissionStatus
    created_at: UTCDatetime


# --- audit -----------------------------------------------------------------


class AuditEventRead(BaseModel):
    id: int
    engagement_id: int
    actor_id: int | None
    module: str
    action: str
    payload: dict[str, Any]
    payload_hash: str
    prev_hash: str
    hash: str
    created_at: UTCDatetime


class ChainReportRead(BaseModel):
    engagement_id: int
    valid: bool
    events_checked: int
    first_break_id: int | None
    reason: str | None


class CheckpointRead(BaseModel):
    id: int
    engagement_id: int
    through_event_id: int | None
    event_count: int
    tip_hash: str
    created_at: UTCDatetime
    dev_key: bool
    sealed: dict[str, Any]


class CheckpointVerifyRead(BaseModel):
    engagement_id: int
    valid: bool
    chain_valid: bool
    checkpoints_checked: int
    first_bad_checkpoint_id: int | None
    reason: str | None


# --- gate probe ------------------------------------------------------------


class GateCheckRequest(BaseModel):
    target_id: int
    channel: Channel


class GateCheckResponse(BaseModel):
    allowed: bool
    commission_id: int
    target_id: int
    channel: Channel
