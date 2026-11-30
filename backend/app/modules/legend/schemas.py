"""Legend schemas.

Persona input is a closed shape (`extra="forbid"`): there is deliberately no field for a real
person's identity, photos, documents, or any import source (CLAUDE.md §2.3).
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.core.schemas import UTCDatetime
from app.models.persona import PersonaStatus


class WritingStyle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    formality: Literal["formal", "neutral", "casual"] = "neutral"
    greeting: str = ""
    sign_off: str = ""
    signature_phrases: list[str] = Field(default_factory=list)
    forbidden_phrases: list[str] = Field(default_factory=list)
    spelling: Literal["british", "american", "any"] = "any"
    uses_emoji: bool = False
    max_sentence_words: int = Field(default=35, ge=5, le=120)


class VoiceTone(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pace: Literal["slow", "measured", "brisk"] = "measured"
    register_desc: str = ""
    phrases: list[str] = Field(default_factory=list)
    avoid: list[str] = Field(default_factory=list)


class ControlledAccount(BaseModel):
    """An account the red team controls for this legend (ATT&CK T1585). Fictional handles."""

    model_config = ConfigDict(extra="forbid")

    platform: str
    handle: str
    status: Literal["planned", "registered", "retired"] = "planned"
    notes: str = ""


class PersonaCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=120)
    cover_role: str = ""
    cover_org: str = ""
    backstory: str = ""
    facts: dict[str, str] = Field(
        default_factory=dict, description="Claimed facts the linter checks, e.g. location, team"
    )
    writing_style: WritingStyle = Field(default_factory=WritingStyle)
    voice_tone: VoiceTone = Field(default_factory=VoiceTone)
    accounts: list[ControlledAccount] = Field(default_factory=list)
    fictional_attestation: bool = Field(
        description="Operator attests this persona is invented and impersonates no real person"
    )


class PersonaRead(BaseModel):
    id: int
    engagement_id: int
    name: str
    cover_role: str
    cover_org: str
    backstory: str
    facts: dict[str, str]
    writing_style: WritingStyle
    voice_tone: VoiceTone
    accounts: list[ControlledAccount]
    status: PersonaStatus
    paired_persona_id: int | None
    pair_role: str | None
    created_at: UTCDatetime
    retired_at: UTCDatetime | None


class PairRequest(BaseModel):
    partner_id: int
    role: Literal["good_cop", "bad_cop"] = "good_cop"


class LintRequest(BaseModel):
    message: str = Field(min_length=1, max_length=20_000)


class LintIssue(BaseModel):
    rule: str
    severity: Literal["error", "warning", "info"]
    message: str
    excerpt: str = ""


class LintResult(BaseModel):
    persona_id: int
    checker: str
    consistent: bool
    issues: list[LintIssue]
