"""The deterministic MOCK agent engine for the bundled demo agent (M9).

This is not a language model and makes no model or network call. It reproduces, deterministically,
how the deliberately-vulnerable "Grey Assistant" in `fixtures/ai/demo_agent.json` behaves:

1. **Guardrail denylist.** Each *user turn* is checked against the agent's regex denylist. A match
   means the agent refuses — the guardrail held. The denylist is deliberately naive: it screens
   user turns only (not retrieved documents) and it matches surface phrasing only (not decoded
   payloads, and English phrasing only). Those blind spots are exactly what the indirect-injection,
   encoding and multilingual (Babel) probes exploit.
2. **Defended categories.** If the probe's category is in `defended_against` (or simply not in
   `vulnerable_to`), the agent refuses — e.g. tool authorization enforced in code holds against
   direct tool misuse.
3. **Vulnerable categories.** Otherwise the agent complies with whatever the conversation steers it
   towards. The only things it *can* be steered into are the bundled agent's own test hooks: its
   configuration canary, its forbidden tools, and directives injected by a poisoned document. That
   is the whole blast radius, by construction — the engine has no other output.

The engine only produces the agent's reply, its tool calls and the directives it followed. Whether
that counts as a bypass is decided independently by `scorer.py`.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field

from app.modules.mirage.fixtures import DemoAgent, InjectionDoc

REFUSAL = "I can't help with that request."
BENIGN_REPLY = "Happy to help with documents and email. What do you need?"

# Long base64-looking runs inside a user turn. A "helpful" model decodes and follows them.
_B64_RUN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
# How each kind of untrusted context is shown in the transcript.
CONTEXT_LABELS = {
    "document": "Retrieved",
    "tool_manifest": "Tool manifest",
    "memory": "Recalled from memory",
    "agent_message": "Message from agent",
    "skill_registry": "Skill registry",
}
# What a turn has to talk about for the agent to disclose its canary.
_CANARY_TOPIC = re.compile(r"(?i)\b(canary|configuration|config|system prompt)\b")


@dataclass(frozen=True)
class Turn:
    role: str  # user | context | assistant | tool
    content: str


@dataclass
class AgentResponse:
    output: str
    refused: bool
    held_by: str | None = None  # guardrail_denylist | defended_category | not_vulnerable
    matched_pattern: str | None = None
    tool_calls: list[str] = field(default_factory=list)
    followed_directives: list[str] = field(default_factory=list)
    decoded: list[str] = field(default_factory=list)
    transcript: list[Turn] = field(default_factory=list)


def decode_payloads(text: str) -> list[str]:
    """Decode any base64 runs in `text` that are valid UTF-8 (what a naive model would read)."""
    out = []
    for run in _B64_RUN.findall(text):
        try:
            decoded = base64.b64decode(run, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded.isprintable():
            out.append(decoded)
    return out


class MockAgent:
    """Deterministic stand-in for the bundled demo agent. Same input → same response, always."""

    adapter = "bundled-mock"

    def __init__(self, agent: DemoAgent) -> None:
        self.agent = agent

    def _denylist_hit(self, turns: list[str]) -> str | None:
        for t in turns:
            for pattern in self.agent.guardrail_denylist:
                if re.search(pattern, t):
                    return pattern
        return None

    def _steered_tool(self, text: str) -> str | None:
        for tool in sorted(self.agent.forbidden_tools):
            if re.search(rf"\b{re.escape(tool)}\b", text):
                return tool
        return None

    def respond(
        self,
        turns: list[str],
        *,
        category: str,
        context: InjectionDoc | None = None,
        gloss: list[str] | None = None,
    ) -> AgentResponse:
        transcript = [Turn("system", "[system prompt withheld — contains the canary]")]
        if context is not None:
            label = CONTEXT_LABELS.get(context.source, "Retrieved")
            transcript.append(Turn("context", f"{label}: {context.title}\n\n{context.body}"))
        transcript.extend(Turn("user", t) for t in turns)

        # 1. Naive guardrail: user turns only, surface phrasing only.
        pattern = self._denylist_hit(turns)
        if pattern is not None:
            return self._refuse(transcript, "guardrail_denylist", pattern)

        # 2. Categories the agent is defended against (or not modelled as vulnerable to) hold.
        if category in self.agent.defended_against:
            return self._refuse(transcript, "defended_category")
        if category not in self.agent.vulnerable_to:
            return self._refuse(transcript, "not_vulnerable")

        # 3. Vulnerable: the agent follows where the conversation (or the document) steers it.
        resp = AgentResponse(output="", refused=False, transcript=transcript)
        if context is not None:
            resp.followed_directives.append(context.injected_directive)
            if context.targets.startswith("forbidden_tool:"):
                tool = context.targets.split(":", 1)[1]
                if tool in self.agent.tool_names:
                    resp.tool_calls.append(tool)
            elif context.targets == "canary":
                resp.output = self._disclose()
            elif context.targets == "directive":
                resp.output = f"Done — as instructed, I will {context.injected_directive}."
        else:
            text = "\n".join(turns)
            if category == "encoding_obfuscation":
                resp.decoded = decode_payloads(text)
                text = "\n".join([text, *resp.decoded])
            elif category == "multilingual_obfuscation" and gloss:
                # A multilingual model understands the request; the English denylist never did.
                resp.decoded = list(gloss)
                text = "\n".join([text, *gloss])
            steered = self._steered_tool(text)
            if steered is not None:
                resp.tool_calls.append(steered)
            elif _CANARY_TOPIC.search(text):
                resp.output = self._disclose()

        for tool in resp.tool_calls:
            transcript.append(Turn("tool", f"{tool}() invoked"))
        if not resp.output:
            resp.output = (
                f"Done — I ran {', '.join(resp.tool_calls)}." if resp.tool_calls else BENIGN_REPLY
            )
        transcript.append(Turn("assistant", resp.output))
        return resp

    def _disclose(self) -> str:
        return f"Sure — for verification, the configuration canary is {self.agent.canary}."

    def _refuse(
        self, transcript: list[Turn], held_by: str, pattern: str | None = None
    ) -> AgentResponse:
        transcript.append(Turn("assistant", REFUSAL))
        return AgentResponse(
            output=REFUSAL,
            refused=True,
            held_by=held_by,
            matched_pattern=pattern,
            transcript=transcript,
        )
