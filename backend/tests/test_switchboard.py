"""The Switchboard: help-desk MFA-reset vishing, emulated and detected."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.modules.bianca import identity
from app.modules.killchain import chains
from app.modules.killchain.logstore import load_events
from tests.conftest import Users, World
from tests.norman_helpers import assemble

HELPDESK_PRETEXT = "Vishing practice — help-desk MFA reset"


def _records(extra: list[dict] | None = None) -> list[identity.LogRecord]:  # type: ignore[type-arg]
    recs = [identity.LogRecord(e.key, e.table, e.body) for e in load_events()]
    for i, body in enumerate(extra or []):
        recs.append(identity.LogRecord(f"{body['_table']}#x{i}", body["_table"], body))
    return recs


def test_chain_shape_and_every_identity_stage_is_emulated() -> None:
    chain = chains.load_chains().by_id()["chain-helpdesk-reset"]
    assert [s.attack_id for s in chain.stages] == ["T1591", "T1656", "T1098.005", "T1078.004"]
    assert [s.emulated for s in chain.stages] == [False, False, True, True]
    assert "T1098.005" in chains.MUST_BE_EMULATED


def test_registration_without_a_reset_is_routine_enrolment() -> None:
    fired = identity.evaluate("det-mfa-reset-register", _records())
    assert fired is not None
    callum = {
        e.key
        for e in load_events()
        if e.table == "AuditLogs" and "callum.reeve" in str(e.body.get("InitiatedBy"))
    }
    assert callum and not (fired & callum)


def test_registration_long_after_a_reset_does_not_fire() -> None:
    late = {
        "_table": "AuditLogs",
        "TimeGenerated": "2026-11-29T18:00:00Z",
        "OperationName": "Reset user password",
        "InitiatedBy": {"user": {"userPrincipalName": "servicedesk.agent@greyholdings.example"}},
        "TargetResources": [{"userPrincipalName": "callum.reeve@greyholdings.example"}],
    }
    # Callum's enrolment was the day before this reset: wrong order, no pair.
    fired = identity.evaluate("det-mfa-reset-register", _records([late]))
    assert fired is not None and "AuditLogs#x0" not in fired


def test_signin_from_a_known_ip_after_reset_does_not_fire() -> None:
    known_ip = {
        "_table": "SigninLogs",
        "TimeGenerated": "2026-11-29T14:20:00Z",
        "UserPrincipalName": "theo.marchetti@greyholdings.example",
        "IPAddress": "203.0.113.55",
        "ResultType": 0,
    }
    fired = identity.evaluate("det-signin-after-reset", _records([known_ip]))
    assert fired is not None and "SigninLogs#x0" not in fired


def test_helpdesk_vishing_practice_script_exists(
    client: TestClient, users: Users, world: World
) -> None:
    cid = assemble(client, users, world, channel="voice", title=HELPDESK_PRETEXT)
    c = client.get(f"/norman/campaigns/{cid}", headers=users.headers("lead")).json()
    assert {"T1656", "T1098.005"} <= set(c["mitre_techniques"])
