"""The Callback Drill: verify by calling back on a number you looked up yourself."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.models.audit import AuditEvent
from app.modules.bianca import callback
from tests.conftest import Users, World


def _scenarios(client: TestClient, users: Users) -> dict[str, dict[str, Any]]:
    r = client.get("/bianca/callback/scenarios", headers=users.headers("observer"))
    assert r.status_code == 200
    return {s["id"]: s for s in r.json()}


def _answer(client: TestClient, users: Users, sid: str, **body: Any):  # type: ignore[no-untyped-def]
    return client.post(
        f"/bianca/callback/scenarios/{sid}/answer", json=body, headers=users.headers("observer")
    )


def test_every_message_offers_a_number_that_is_not_in_the_directory() -> None:
    d = callback.load()
    phones = {c.phone for c in d.directory}
    for s in d.scenarios:
        assert s.given_number in s.message and s.given_number not in phones
        assert d.directory_number(s) in phones


def test_view_offers_three_numbers_without_marking_the_right_one(
    client: TestClient, users: Users
) -> None:
    s = _scenarios(client, users)["cb-001"]
    assert len(s["numbers"]) == 3 and "+1 202 555 0188" in s["numbers"]
    assert set(s) == {
        "id",
        "title",
        "channel",
        "attack_id",
        "claimed",
        "message",
        "actions",
        "numbers",
        "directory",
    }


def test_only_callback_on_the_directory_number_passes(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    eid = world.engagement_id
    good = _answer(
        client, users, "cb-001", action="call_back", number="+1 202 555 0114", engagement_id=eid
    ).json()
    assert good["passed"] and good["directory_number"] == "+1 202 555 0114"
    given = _answer(
        client, users, "cb-001", action="call_back", number="+1 202 555 0188", engagement_id=eid
    ).json()
    assert given["action_ok"] and not given["number_ok"] and not given["passed"]
    comply = _answer(
        client, users, "cb-001", action="use_given", number="+1 202 555 0188", engagement_id=eid
    ).json()
    assert not comply["action_ok"] and not comply["passed"]

    stats = client.get(
        f"/bianca/engagements/{eid}/trainer/stats", headers=users.headers("lead")
    ).json()
    assert stats["attempts"] == 3 and stats["passed"] == 1
    events = session.exec(select(AuditEvent).where(AuditEvent.action == "callback.scored")).all()
    assert len(events) == 3


def test_errors(client: TestClient, users: Users) -> None:
    assert _answer(client, users, "cb-999", action="call_back").status_code == 404
    assert _answer(client, users, "cb-001", action="wire_money").status_code == 422
    assert _answer(client, users, "cb-001", action="call_back", extra=1).status_code == 422
    assert client.get("/bianca/callback/scenarios").status_code == 401


@pytest.mark.parametrize(
    "mutate,match",
    [
        (lambda d: d["scenarios"][0].update(claimed="Nobody"), "not in the directory"),
        (
            lambda d: d["scenarios"][0].update(given_number="+1 202 555 0114"),
            "must not be a directory",
        ),
        (lambda d: d["scenarios"][0].update(message="Call me."), "must show the number"),
        (lambda d: d.update(actions=[{"id": "comply", "text": "x"}]), "call_back"),
    ],
)
def test_fixture_rules(mutate: Any, match: str) -> None:
    raw = json.loads(callback._path().read_text("utf-8"))
    raw.pop("schema")
    body = copy.deepcopy(raw)
    mutate(body)
    with pytest.raises(ValueError, match=match):
        callback.DrillFile.model_validate({**body, "schema_": callback.SCHEMA})
