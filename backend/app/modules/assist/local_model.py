"""Operator assist on a local model (Ollama), opt-in and loopback only.

`JACKAL_ASSIST_BACKEND=ollama` plus `JACKAL_ASSIST_LOCAL_MODEL_URL` (a loopback address, checked
by the same transport The Local Asset uses) swaps the deterministic mock for a model the operator
runs on their own machine. Nothing leaves the machine and there is no hosted-model backend.

A model is less predictable than the mock, so its output is held to more checks, not fewer. The
model is told the rules; Jackal then enforces them on what comes back, whatever the model said:

- every draft still passes `assert_benign` and, for pretexts, the no-capture check (service.py);
- **grounding**: every web address, email address and phone number in the draft must appear
  in the inputs. A model that invents a link or a contact detail is refused;
- **the training link survives**: a pretext built on a template with the static training-page
  marker must keep it verbatim, so a "click" still lands on the awareness page;
- a length cap, and an empty reply is refused.

The prompt carries only what the mock would use: the target's fictional name and org, collected
dossier facts with their citations, the built-in template, or pre-computed report lines.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable

from app.connectors import ollama_local
from app.modules.assist.backends import (
    AssistModelUnavailable,
    AssistOutputRefused,
    AssistRequest,
    MockAssist,
)

Transport = Callable[[str, str, list[dict[str, str]]], str]

MAX_DRAFT_CHARS = 4000
TRAINING_MARKER = "[training link: static awareness page]"

# Web addresses (scheme form, written without a literal scheme separator so this file stays
# free of URLs), bare www. hosts, email addresses and phone numbers.
_URL = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*:/{2}[^\s)>\]]+|\bwww\.[^\s)>\]]+")
_EMAIL = re.compile(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b")
_PHONE = re.compile(r"(?<![\w.])\+?\d[\d ()-]{7,}\d(?![\w.])")

SYSTEM_PROMPT = """You draft copy for an authorized, commissioned social-engineering simulation.
Rules you must follow:
- Use only the facts given. Do not invent names, links, email addresses or phone numbers.
- Never ask the reader for a password, code, credential, payment or any other secret.
- Never include a web link. If the input contains the marker
  [training link: static awareness page], keep it exactly as written; it is the only link.
- The people and organisations are fictional test fixtures; do not tie them to real ones.
- Reply with the draft text only: no preamble, no commentary, no markdown fences."""


def _task_prompt(req: AssistRequest) -> str:
    facts = [
        {"type": f.data_type, "value": f.value, "confidence": f.confidence, "source": f.citation}
        for f in req.facts
    ]
    if req.task == "osint_summary":
        return (
            f"Summarise the reconnaissance findings for {req.subject} ({req.org}) for the "
            "operator, in at most 8 short bullet points, highest confidence first, naming the "
            "source of each.\nFindings (JSON):\n" + json.dumps(facts, indent=1)
        )
    if req.task == "pretext_draft":
        baseline = MockAssist().draft(req)
        return (
            f"Adapt this {req.channel or 'email'} simulation draft to {req.subject} at {req.org} "
            "using the findings, so it reads naturally. Keep the subject line format "
            "('Subject: ...'), keep it under 180 words, and keep the training-link marker.\n"
            f"Draft:\n{baseline}\n\nFindings (JSON):\n" + json.dumps(facts, indent=1)
        )
    return (
        f"Write a short executive summary of the engagement {req.subject} for {req.org} from "
        "these measured results. State only these numbers; add no others.\nResults:\n"
        + "\n".join(f"- {line}" for line in req.lines)
    )


def _inputs_text(req: AssistRequest) -> str:
    parts = [req.subject, req.org, req.template_title, req.template_body, *req.lines]
    parts += list(req.values.values())
    for f in req.facts:
        parts += [f.value, f.citation]
    return "\n".join(parts).lower()


def check_grounded(text: str, req: AssistRequest) -> str:
    """Refuse a draft that is empty, too long, invents a link or contact detail, or (for a
    pretext) drops the training-page marker. Returns the stripped draft."""
    draft = text.strip()
    if not draft:
        raise AssistOutputRefused("draft refused: the local model returned nothing")
    if len(draft) > MAX_DRAFT_CHARS:
        raise AssistOutputRefused(f"draft refused: longer than {MAX_DRAFT_CHARS} characters")
    known = _inputs_text(req)
    for label, pattern in (("link", _URL), ("email address", _EMAIL), ("phone number", _PHONE)):
        for match in pattern.findall(draft):
            if match.lower().rstrip(".,;:") not in known:
                raise AssistOutputRefused(
                    f"draft refused: it contains a {label} that is not in the inputs ({match})"
                )
    keeps_marker = TRAINING_MARKER in draft
    if req.task == "pretext_draft" and TRAINING_MARKER in req.template_body and not keeps_marker:
        raise AssistOutputRefused(
            "draft refused: the model dropped the static training-page link marker"
        )
    return draft


class OllamaAssist:
    """Drafts from a model on this machine, held to the grounding checks above."""

    name = "ollama"
    model_called = True

    def __init__(self, url: str, model: str, transport: Transport | None = None) -> None:
        self.url = ollama_local.loopback_url(url)
        self.model = model
        self._chat: Transport = transport or (
            lambda u, m, msgs: ollama_local.chat(u, m, msgs, timeout=120.0)
        )

    def draft(self, req: AssistRequest) -> str:
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": _task_prompt(req)},
        ]
        try:
            reply = self._chat(self.url, self.model, messages)
        except ollama_local.LocalModelError as exc:
            raise AssistModelUnavailable(str(exc)) from exc
        return check_grounded(reply, req)
