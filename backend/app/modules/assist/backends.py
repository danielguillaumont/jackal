"""Operator-assist backends (M9 feature E): a seam for an optional local LLM.

`MockAssist`, the default, is deterministic. It composes its drafts from the inputs it is given
(dossier facts, a benign built-in pretext template, engagement metrics) and calls no model. The
local-model backend (`ollama`) is roadmap and opt-in: the stub below names the seam and raises until
someone deliberately implements it against a local model they run. There is no hosted-model backend.

Whatever the backend, every draft passes `assert_benign` before it leaves the module. A draft that
asks the reader for a secret is refused rather than returned.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal, Protocol

from app.core.config import get_settings

Task = Literal["pretext_draft", "osint_summary", "report_synthesis"]

# Phrases a simulation draft must never contain: it would be asking the reader for a secret.
_SECRET_REQUEST = re.compile(
    r"(?i)\b(password|passcode|pin number|one[- ]time (pass)?code|otp|mfa code|verification code|"
    r"credentials?|log ?in details|sign[- ]in details|bank details|card number|security code)\b"
)


class AssistOutputRefused(ValueError):
    pass


class AssistNotConfiguredError(RuntimeError):
    pass


def assert_benign(text: str) -> str:
    m = _SECRET_REQUEST.search(text)
    if m:
        raise AssistOutputRefused(f"draft refused: it mentions '{m.group(0)}' (no secret requests)")
    return text


@dataclass(frozen=True)
class Fact:
    data_type: str
    value: str
    confidence: float
    citation: str


@dataclass(frozen=True)
class AssistRequest:
    task: Task
    subject: str  # target or engagement name
    org: str = ""
    channel: str = ""
    facts: list[Fact] = field(default_factory=list)
    template_title: str = ""
    template_body: str = ""
    values: dict[str, str] = field(default_factory=dict)
    lines: list[str] = field(default_factory=list)  # pre-computed report lines


class AssistBackend(Protocol):
    name: str
    model_called: bool

    def draft(self, req: AssistRequest) -> str: ...


class MockAssist:
    """Deterministic drafts from the inputs only. No model, no network."""

    name = "mock"
    model_called = False

    def draft(self, req: AssistRequest) -> str:
        if req.task == "osint_summary":
            return self._osint(req)
        if req.task == "pretext_draft":
            return self._pretext(req)
        return self._report(req)

    def _osint(self, req: AssistRequest) -> str:
        if not req.facts:
            return f"No dossier findings collected for {req.subject} yet."
        top = sorted(req.facts, key=lambda f: -f.confidence)
        sources = sorted({f.citation for f in req.facts})
        lines = [
            f"{req.subject} ({req.org}): {len(req.facts)} finding(s) from "
            f"{len(sources)} cited source(s)."
        ]
        lines += [f"- {f.data_type.replace('_', ' ')}: {f.value}" for f in top[:6]]
        return "\n".join(lines)

    def _pretext(self, req: AssistRequest) -> str:
        body = req.template_body
        for key, val in req.values.items():
            body = body.replace("{" + key + "}", val)
        return f"Subject: {req.template_title}\n\n{body}"

    def _report(self, req: AssistRequest) -> str:
        head = f"Engagement summary: {req.subject}."
        return "\n".join([head, *[f"- {line}" for line in req.lines]])


class OllamaAssistStub:
    """Roadmap: an opt-in local model (Ollama) the operator runs. Not implemented; never default."""

    name = "ollama"
    model_called = False

    def draft(self, req: AssistRequest) -> str:
        raise AssistNotConfiguredError(
            "The local-LLM (Ollama) assist is roadmap and opt-in. The default mock needs no model."
        )


def get_assist_backend() -> AssistBackend:
    """FastAPI dependency. `JACKAL_ASSIST_BACKEND`: `mock` (default) or `ollama` (stub)."""
    choice = get_settings().assist_backend.lower()
    if choice == "mock":
        return MockAssist()
    if choice == "ollama":
        return OllamaAssistStub()
    raise ValueError(f"unknown JACKAL_ASSIST_BACKEND '{choice}'")
