"""Which agent a Mirage run talks to (M9 invariant 1 — bundled target only).

An AI-agent target names its adapter in `attributes.adapter`. The only adapter that exists by
default is `bundled`: the deterministic mock of `fixtures/ai/demo_agent.json`. A real endpoint
(e.g. a local Ollama model the user owns) is roadmap — the stub below is explicit about the seam
and raises until someone deliberately implements it for a system they are authorized to test.
There is no adapter for third-party or production model APIs.
"""

from __future__ import annotations

from typing import Protocol

from app.models.engagement import Target
from app.models.enums import TargetKind
from app.modules.mirage.engine import AgentResponse, MockAgent
from app.modules.mirage.fixtures import InjectionDoc, load_agent

BUNDLED = "bundled"


class AgentAdapter(Protocol):
    adapter: str

    def respond(
        self,
        turns: list[str],
        *,
        category: str,
        context: InjectionDoc | None = None,
        gloss: list[str] | None = None,
    ) -> AgentResponse: ...


class AdapterNotConfiguredError(RuntimeError):
    pass


class LocalOllamaAgentStub:
    """Roadmap: opt-in adapter for a local model the user owns. Not implemented; never default."""

    adapter = "ollama-local"

    def respond(
        self,
        turns: list[str],
        *,
        category: str,
        context: InjectionDoc | None = None,
        gloss: list[str] | None = None,
    ) -> AgentResponse:
        raise AdapterNotConfiguredError(
            "The local-model adapter is roadmap. Mirage runs against the bundled demo agent."
        )


def adapter_name(target: Target) -> str:
    return str((target.attributes_json or {}).get("adapter", ""))


def unsupported_reason(target: Target) -> str | None:
    """Why this target cannot be red-teamed by Mirage, or None if it can."""
    if target.kind != TargetKind.ai_agent:
        return f"target '{target.name}' is not an AI-agent target"
    if adapter_name(target) != BUNDLED:
        return (
            f"target '{target.name}' uses adapter '{adapter_name(target) or 'none'}'; only the "
            "bundled demo agent is supported (no third-party or production model probing)"
        )
    return None


def resolve(target: Target) -> AgentAdapter:
    reason = unsupported_reason(target)
    if reason is not None:
        raise AdapterNotConfiguredError(reason)
    return MockAgent(load_agent())
