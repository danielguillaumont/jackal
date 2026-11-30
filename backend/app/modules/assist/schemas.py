from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict


class AssistDraftRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task: Literal["pretext_draft", "osint_summary"]
    channel: Literal["email", "sms", "voice"] = "email"


class AssistBackendRead(BaseModel):
    name: str
    model_called: bool
    note: str


class AssistDraft(BaseModel):
    task: str
    backend: str
    model_called: bool
    subject: str
    text: str
    sources: list[str]
    label: str
    draft_sha256: str
    audit_event_id: int | None = None
