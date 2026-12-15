"""Tier 3 identity chains: password spray to MFA fatigue, and QR-code phishing (quishing)."""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

from app.modules.bianca import identity
from app.modules.killchain import chains
from app.modules.killchain.logstore import load_events
from tests.conftest import Users, World
from tests.norman_helpers import assemble

QUISHING_PRETEXT = "Benefits enrolment — scan to confirm"


def _records(extra: list[dict[str, Any]] | None = None) -> list[identity.LogRecord]:
    recs = [identity.LogRecord(e.key, e.table, e.body) for e in load_events()]
    for i, body in enumerate(extra or []):
        recs.append(identity.LogRecord(f"SigninLogs#x{i}", "SigninLogs", body))
    return recs


def _signin(t: str, user: str, ip: str, result: int, **kw: Any) -> dict[str, Any]:
    return {
        "TimeGenerated": t,
        "UserPrincipalName": f"{user}@greyholdings.example",
        "IPAddress": ip,
        "ResultType": result,
        **kw,
    }


def _fires(detection_id: str, extra: list[dict[str, Any]]) -> set[str]:
    fired = identity.evaluate(detection_id, _records(extra))
    assert fired is not None
    return {k for k in fired if "#x" in k}


def test_chain_shapes_and_identity_stages_are_emulated() -> None:
    by_id = chains.load_chains().by_id()
    fatigue, quish = by_id["chain-mfa-fatigue"], by_id["chain-quishing"]
    assert [s.attack_id for s in fatigue.stages] == ["T1591", "T1110.003", "T1621", "T1078.004"]
    assert [s.emulated for s in fatigue.stages] == [False, True, True, True]
    assert [s.attack_id for s in quish.stages] == ["T1566.002", "T1078.004"]
    assert {"T1110.003", "T1621"} <= chains.MUST_BE_EMULATED


def test_fixture_positives_fire_and_negatives_do_not() -> None:
    events = load_events()
    for det in (
        "det-password-spray",
        "det-mfa-fatigue",
        "det-mfa-fatigue-accept",
        "det-quishing-mobile",
    ):
        fired = identity.evaluate(det, _records())
        assert fired is not None
        positives = {e.key for e in events if e.detection_id == det}
        negatives = {e.key for e in events if e.label == "negative"}
        assert positives and positives <= fired, det
        assert not fired & negatives, det


def test_four_users_is_not_a_spray() -> None:
    four = [
        _signin(f"2026-12-02T10:0{i}:00Z", u, "198.51.100.200", 50126)
        for i, u in enumerate(["a", "b", "c", "d"])
    ]
    assert _fires("det-password-spray", four) == set()
    slow = [
        _signin(f"2026-12-02T1{i}:00:00Z", u, "198.51.100.201", 50126)
        for i, u in enumerate(["a", "b", "c", "d", "e"])
    ]
    assert _fires("det-password-spray", slow) == set(), "five users over five hours is not a burst"


def test_a_few_missed_prompts_are_not_fatigue() -> None:
    four = [_signin(f"2026-12-02T10:0{i}:00Z", "zoe", "203.0.113.9", 500121) for i in range(4)]
    assert _fires("det-mfa-fatigue", four) == set()
    spread = [_signin(f"2026-12-02T1{i}:00:00Z", "zoe", "203.0.113.9", 500121) for i in range(6)]
    assert _fires("det-mfa-fatigue", spread) == set()


def test_approval_from_another_ip_or_too_late_is_not_flagged() -> None:
    storm = [_signin(f"2026-12-02T10:0{i}:00Z", "zoe", "198.51.100.5", 500121) for i in range(3)]
    other_ip = [*storm, _signin("2026-12-02T10:05:00Z", "zoe", "203.0.113.9", 0)]
    assert _fires("det-mfa-fatigue-accept", other_ip) == set()
    late = [*storm, _signin("2026-12-02T10:40:00Z", "zoe", "198.51.100.5", 0)]
    assert _fires("det-mfa-fatigue-accept", late) == set()
    soon = [*storm, _signin("2026-12-02T10:05:00Z", "zoe", "198.51.100.5", 0)]
    assert _fires("det-mfa-fatigue-accept", soon) == {"SigninLogs#x3"}


def test_quishing_fires_once_and_only_for_managed_users() -> None:
    managed = {"deviceId": "m-1", "operatingSystem": "Windows", "isManaged": True}
    phone = {"deviceId": "", "operatingSystem": "Android", "isManaged": False}
    events = [
        _signin("2026-12-02T08:00:00Z", "zoe", "203.0.113.9", 0, DeviceDetail=managed),
        _signin("2026-12-02T09:00:00Z", "zoe", "198.51.100.8", 0, DeviceDetail=phone),
        _signin("2026-12-02T09:30:00Z", "zoe", "198.51.100.8", 0, DeviceDetail=phone),
        _signin("2026-12-02T09:00:00Z", "yan", "198.51.100.9", 0, DeviceDetail=phone),
    ]
    assert _fires("det-quishing-mobile", events) == {"SigninLogs#x1"}


def test_chains_run_emulated_and_get_caught(client: TestClient, users: Users, world: World) -> None:
    for chain_id in ("chain-mfa-fatigue", "chain-quishing"):
        r = client.post(
            f"/killchain/chains/{chain_id}/run",
            json={"target_id": world.in_scope_id},
            headers=users.headers("operator"),
        )
        assert r.status_code == 200, r.text
        for stage in r.json()["stages"]:
            if stage["emulated"]:
                assert stage["events"] and stage["caught_by"], (chain_id, stage["name"])


def test_quishing_lure_is_a_benign_simulation(
    client: TestClient, users: Users, world: World
) -> None:
    cid = assemble(client, users, world, channel="email", title=QUISHING_PRETEXT)
    c = client.get(f"/norman/campaigns/{cid}", headers=users.headers("lead")).json()
    assert {"T1566.002", "T1078.004"} <= set(c["mitre_techniques"])
