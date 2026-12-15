"""The Callback Drill — verify-by-callback practice for finance and service-desk staff.

Each scenario is a fictional request (voicemail, email or SMS) that names a person and offers a
number to call. The trainee picks what to do and which number to dial. Passing takes both: the
callback, and the number from the directory rather than the one in the message. Attempts are
stored as trainer attempts, so they count in the engagement's trainer pass rate and resilience
score. No call or message is ever placed or sent.
"""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path

from pydantic import BaseModel, ConfigDict, model_validator

from app.core.config import get_settings

SCHEMA = "jackal.callback_drill.v1"
CORRECT_ACTION = "call_back"


class Contact(BaseModel):
    name: str
    role: str
    phone: str


class Action(BaseModel):
    id: str
    text: str


class Scenario(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    channel: str
    attack_id: str
    claimed: str
    message: str
    given_number: str
    decoy_number: str
    explanation: str


class DrillFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_: str
    note: str = ""
    directory: list[Contact]
    actions: list[Action]
    scenarios: list[Scenario]

    @model_validator(mode="after")
    def _consistent(self) -> DrillFile:
        names = {c.name: c.phone for c in self.directory}
        phones = set(names.values())
        if CORRECT_ACTION not in {a.id for a in self.actions}:
            raise ValueError(f"actions must include {CORRECT_ACTION!r}")
        for s in self.scenarios:
            if s.claimed not in names:
                raise ValueError(f"{s.id}: {s.claimed!r} is not in the directory")
            if s.given_number in phones:
                raise ValueError(
                    f"{s.id}: the number in the message must not be a directory number"
                )
            if s.given_number not in s.message:
                raise ValueError(f"{s.id}: the message must show the number it offers")
        return self

    def by_id(self) -> dict[str, Scenario]:
        return {s.id: s for s in self.scenarios}

    def directory_number(self, s: Scenario) -> str:
        return next(c.phone for c in self.directory if c.name == s.claimed)


class ScenarioView(BaseModel):
    id: str
    title: str
    channel: str
    attack_id: str
    claimed: str
    message: str
    actions: list[Action]
    numbers: list[str]  # the given, directory and decoy numbers, in a fixed shuffled order
    directory: list[Contact]


class CallbackResult(BaseModel):
    scenario_id: str
    action_ok: bool
    number_ok: bool
    passed: bool
    directory_number: str
    explanation: str


def _path() -> Path:
    return get_settings().fixtures_dir / "callback_drill.json"


@lru_cache(maxsize=2)
def _load(path: str, mtime: float) -> DrillFile:
    raw = json.loads(Path(path).read_text("utf-8"))
    schema = raw.pop("schema", None)
    if schema != SCHEMA:
        raise ValueError(f"expected schema {SCHEMA!r}")
    return DrillFile.model_validate({**raw, "schema_": schema})


def load() -> DrillFile:
    p = _path()
    return _load(str(p), p.stat().st_mtime)


def view(d: DrillFile, s: Scenario) -> ScenarioView:
    numbers = sorted(
        {s.given_number, d.directory_number(s), s.decoy_number},
        key=lambda n: hashlib.sha256(f"{s.id}|{n}".encode()).hexdigest(),
    )
    return ScenarioView(
        id=s.id,
        title=s.title,
        channel=s.channel,
        attack_id=s.attack_id,
        claimed=s.claimed,
        message=s.message,
        actions=d.actions,
        numbers=numbers,
        directory=d.directory,
    )


def score(d: DrillFile, s: Scenario, action: str, number: str | None) -> CallbackResult:
    right_number = d.directory_number(s)
    action_ok = action == CORRECT_ACTION
    number_ok = action_ok and number == right_number
    return CallbackResult(
        scenario_id=s.id,
        action_ok=action_ok,
        number_ok=number_ok,
        passed=action_ok and number_ok,
        directory_number=right_number,
        explanation=s.explanation,
    )
