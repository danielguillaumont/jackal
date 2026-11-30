"""M9 feature D — campaign detectability / OPSEC score from the maintainer's rubric."""

from __future__ import annotations

import copy
import json

import pytest
from fastapi.testclient import TestClient

from app.modules.norman import detectability
from tests.conftest import Users, World
from tests.norman_helpers import assemble


def _raw() -> dict:  # type: ignore[type-arg]
    return json.loads(detectability.rubric_path().read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def _score(client: TestClient, users: Users, cid: int, *assume: str):  # type: ignore[no-untyped-def]
    q = "&".join(f"assume={a}" for a in assume)
    return client.get(
        f"/norman/campaigns/{cid}/detectability?{q}", headers=users.headers("observer")
    )


def test_rubric_loads_and_weights_sum_to_100() -> None:
    r = detectability.load_rubric()
    assert len(r.factors) == 8
    assert sum(f.weight for f in r.factors) == 100
    assert [r.band(s).label.split(" ")[0] for s in (0, 33, 34, 66, 67, 100)] == [
        "Low",
        "Low",
        "Moderate",
        "Moderate",
        "High",
        "High",
    ]


def test_rubric_loader_is_strict() -> None:
    bad = copy.deepcopy(_raw())
    bad["scoring"]["bands"] = bad["scoring"]["bands"][:2]
    with pytest.raises(detectability.RubricError, match="no band covers"):
        detectability.parse(bad)
    dup = copy.deepcopy(_raw())
    dup["factors"].append(dup["factors"][0])
    with pytest.raises(detectability.RubricError, match="duplicate"):
        detectability.parse(dup)


def test_email_impersonation_campaign_is_scored_from_derived_factors(
    client: TestClient, users: Users, world: World
) -> None:
    cid = assemble(client, users, world)  # supplier onboarding pretext: T1566.002 + T1656
    body = _score(client, users, cid).json()
    present = {f["id"]: f["basis"] for f in body["factors"] if f["present"]}
    assert present == {"channel": "derived", "display_name_spoof": "derived"}
    assert body["score"] == 8 + 15
    assert body["band"].startswith("Low")
    assert [d["id"] for d in body["detections"]] == ["det-impersonation"]
    assert body["detections"][0]["because"] == ["Display-name impersonation of a VIP"]


def test_what_if_assumptions_raise_the_score_and_list_detections(
    client: TestClient, users: Users, world: World
) -> None:
    cid = assemble(client, users, world)
    body = _score(client, users, cid, "domain_age", "lookalike_domain").json()
    assert body["score"] == 23 + 20 + 12
    assert body["band"].startswith("Moderate")
    assert body["assumed"] == ["domain_age", "lookalike_domain"]
    dets = {d["id"]: d for d in body["detections"]}
    assert set(dets) == {
        "det-impersonation",
        "det-newdomain-click",
        "det-token-replay",
        "det-lookalike-domain",
    }
    # Every rubric citation resolves against the merged detection registry.
    assert all(d["resolved"] and d["name"] and d["data_source"] for d in dets.values())
    assert dets["det-lookalike-domain"]["name"] == "First-seen look-alike sender domain"


def test_emulated_aitm_run_against_a_recipient_is_derived(
    client: TestClient, users: Users, world: World
) -> None:
    cid = assemble(client, users, world)
    r = client.post(
        "/killchain/chains/chain-aitm/run",
        json={"target_id": world.in_scope_id},
        headers=users.headers("operator"),
    )
    assert r.status_code == 200, r.text
    body = _score(client, users, cid).json()
    present = {f["id"] for f in body["factors"] if f["present"]}
    assert {"aitm_token_replay", "hosting_infra"} <= present
    assert body["score"] == 23 + 20 + 8
    hosting = next(d for d in body["detections"] if d["id"] == "det-hosting-asn")
    assert set(hosting["because"]) == {
        "AiTM session reused across networks",
        "Infrastructure on a known hosting/VPS ASN",
    }


def test_sms_campaign_has_no_channel_factor(client: TestClient, users: Users, world: World) -> None:
    from tests.norman_helpers import pretext_id

    pid = pretext_id(client, users, "Executive travel — quick confirmation")
    r = client.post(
        f"/norman/engagements/{world.engagement_id}/campaigns",
        json={
            "name": "sms",
            "channel": "sms",
            "pretext_id": pid,
            "recipient_target_ids": [world.in_scope_id],
        },
        headers=users.headers("operator"),
    )
    body = _score(client, users, r.json()["id"]).json()
    assert body["score"] == 0 and body["detections"] == []


def test_unknown_assumption_is_rejected_and_nothing_is_audited(
    client: TestClient, users: Users, world: World
) -> None:
    cid = assemble(client, users, world)
    before = client.get(
        f"/engagements/{world.engagement_id}/audit", headers=users.headers("lead")
    ).json()
    assert _score(client, users, cid, "evasion_mode").status_code == 422
    _score(client, users, cid, "domain_age")
    after = client.get(
        f"/engagements/{world.engagement_id}/audit", headers=users.headers("lead")
    ).json()
    assert len(after) == len(before)  # scoring is read-only
