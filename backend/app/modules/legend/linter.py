"""Persona consistency linter.

A quality-assurance aid for the operator's own invented persona. Given a draft message and the
persona the operator created, it compares the draft against that persona's SELF-DECLARED style
profile and claimed facts, and flags where the draft drifts from what the operator said the
legend sounds like (formality, sign-off, signature phrases, spelling, claimed org/role/location).

It analyses only the operator's own draft against the operator's own declared profile. It does not
model, ingest, or replicate any real individual (CLAUDE.md §2.3). v1 is rules-based;
`ConsistencyChecker` is the seam for an optional local LLM-assisted checker later.
"""

from __future__ import annotations

import re
from typing import Protocol

from app.modules.legend.schemas import LintIssue, PersonaRead

CASUAL_MARKERS = ["hey", "hiya", "gonna", "wanna", "lol", "no worries", "thx", "btw"]
FORMAL_MARKERS = ["dear sir", "dear madam", "i trust this finds you well", "yours faithfully"]

# (british, american) spelling pairs
SPELLING_PAIRS = [
    ("organise", "organize"),
    ("organisation", "organization"),
    ("prioritise", "prioritize"),
    ("authorise", "authorize"),
    ("finalise", "finalize"),
    ("colour", "color"),
    ("favour", "favor"),
    ("behaviour", "behavior"),
    ("centre", "center"),
    ("cheque", "check"),
    ("programme", "program"),
    ("licence", "license"),
]

EMOJI = re.compile("[\U0001f300-\U0001faff☀-➿]")
ORG_CLAIM = re.compile(
    r"(?i:\bhere at|\bon behalf of|\bfrom the team at|\bI work at)\s+"
    r"([A-Z][\w&\-]*(?:\s+[A-Z][\w&\-]*)*)"
)
LOCATION_CLAIM = re.compile(
    r"(?i:\bbased in|\bour office in|\bI'm in)\s+([A-Z][\w\-]*(?:\s+[A-Z][\w\-]*)*)"
)


class ConsistencyChecker(Protocol):
    name: str

    def check(self, persona: PersonaRead, message: str) -> list[LintIssue]: ...


def _contains(text: str, needle: str) -> bool:
    return re.search(r"\b" + re.escape(needle) + r"\b", text, re.IGNORECASE) is not None


def _excerpt(message: str, needle: str) -> str:
    m = re.search(re.escape(needle), message, re.IGNORECASE)
    if not m:
        return ""
    start, end = max(0, m.start() - 20), min(len(message), m.end() + 20)
    return ("…" if start else "") + message[start:end].strip() + ("…" if end < len(message) else "")


class RuleBasedChecker:
    """Compares the draft to the persona's declared profile. No external data, no real people."""

    name = "rules-v1"

    def check(self, persona: PersonaRead, message: str) -> list[LintIssue]:
        style = persona.writing_style
        low = message.lower()
        issues: list[LintIssue] = []

        # Formality drift against the declared setting.
        if style.formality == "formal":
            for marker in CASUAL_MARKERS:
                if _contains(low, marker):
                    issues.append(
                        LintIssue(
                            rule="formality",
                            severity="error",
                            message=f"Persona is declared formal; draft uses casual '{marker}'.",
                            excerpt=_excerpt(message, marker),
                        )
                    )
        elif style.formality == "casual":
            for marker in FORMAL_MARKERS:
                if marker in low:
                    issues.append(
                        LintIssue(
                            rule="formality",
                            severity="warning",
                            message=f"Persona is declared casual; draft uses stiff '{marker}'.",
                            excerpt=_excerpt(message, marker),
                        )
                    )

        # Declared greeting / sign-off missing.
        if style.greeting and not _contains(low, style.greeting.lower()):
            issues.append(
                LintIssue(
                    rule="greeting",
                    severity="info",
                    message=f"Draft omits the persona's greeting '{style.greeting}'.",
                )
            )
        if style.sign_off and style.sign_off.lower() not in low:
            issues.append(
                LintIssue(
                    rule="sign_off",
                    severity="warning",
                    message=f"Draft does not close with the persona's sign-off '{style.sign_off}'.",
                )
            )

        # Phrases the operator marked as off-limits for this legend.
        for phrase in style.forbidden_phrases:
            if phrase and _contains(low, phrase.lower()):
                issues.append(
                    LintIssue(
                        rule="forbidden_phrase",
                        severity="error",
                        message=f"Draft contains a phrase the persona avoids: '{phrase}'.",
                        excerpt=_excerpt(message, phrase),
                    )
                )

        # Spelling convention drift.
        if style.spelling in {"british", "american"}:
            wrong_index = 1 if style.spelling == "british" else 0
            label = "American" if style.spelling == "british" else "British"
            for pair in SPELLING_PAIRS:
                wrong = pair[wrong_index]
                if _contains(low, wrong):
                    issues.append(
                        LintIssue(
                            rule="spelling",
                            severity="warning",
                            message=f"Persona spelling is {style.spelling}; '{wrong}' is {label}.",
                            excerpt=_excerpt(message, wrong),
                        )
                    )

        # Emoji against the declared setting.
        if not style.uses_emoji and EMOJI.search(message):
            issues.append(
                LintIssue(
                    rule="emoji",
                    severity="warning",
                    message="Persona does not use emoji, but the draft contains one.",
                )
            )

        # Over-long sentences.
        for sentence in re.split(r"(?<=[.!?])\s+", message.strip()):
            words = sentence.split()
            if len(words) > style.max_sentence_words:
                issues.append(
                    LintIssue(
                        rule="sentence_length",
                        severity="info",
                        message=(
                            f"A sentence runs {len(words)} words; the persona's style caps at "
                            f"{style.max_sentence_words}."
                        ),
                        excerpt=" ".join(words[:8]) + "…",
                    )
                )
                break

        issues.extend(self._check_claimed_facts(persona, message))
        return issues

    def _check_claimed_facts(self, persona: PersonaRead, message: str) -> list[LintIssue]:
        """Catch the draft claiming an org/role/location that contradicts the persona's cover."""
        issues: list[LintIssue] = []

        for m in ORG_CLAIM.finditer(message):
            claimed = m.group(1).strip()
            if persona.cover_org and claimed.lower() not in persona.cover_org.lower():
                issues.append(
                    LintIssue(
                        rule="claimed_org",
                        severity="error",
                        message=(
                            f"Draft claims org '{claimed}', but the persona's cover org is "
                            f"'{persona.cover_org}'."
                        ),
                        excerpt=m.group(0),
                    )
                )

        for m in LOCATION_CLAIM.finditer(message):
            claimed = m.group(1).strip()
            declared = str(persona.facts.get("location", ""))
            if declared and claimed.lower() not in declared.lower():
                issues.append(
                    LintIssue(
                        rule="claimed_location",
                        severity="warning",
                        message=(f"Draft location '{claimed}' differs from declared '{declared}'."),
                        excerpt=m.group(0),
                    )
                )

        if persona.cover_role:
            role = persona.cover_role.lower()
            # If the draft asserts a different titled role than the declared cover role.
            for m in re.finditer(
                r"\bI am (?:a |an |the )?([A-Za-z][\w \-]{2,40}?)(?=[,.]| at | for |$)", message
            ):
                claimed_role = m.group(1).strip().lower()
                if claimed_role and claimed_role not in role and role not in claimed_role:
                    issues.append(
                        LintIssue(
                            rule="claimed_role",
                            severity="info",
                            message=(
                                f"Draft role '{m.group(1).strip()}' differs from cover "
                                f"role '{persona.cover_role}'."
                            ),
                            excerpt=m.group(0),
                        )
                    )
        return issues


def lint(
    persona: PersonaRead, message: str, checker: ConsistencyChecker | None = None
) -> list[LintIssue]:
    return (checker or RuleBasedChecker()).check(persona, message)
