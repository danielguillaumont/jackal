"""M8 — emulated attack chains, identity detections, offline evaluation, coverage."""

from __future__ import annotations

import copy
import json

import pytest
import yaml
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.models.audit import AuditEvent
from app.models.killchain import ChainRun, SyntheticLogEvent
from app.modules.bianca import identity
from app.modules.killchain import chains, logstore
from tests.conftest import Users, World

NEW_TECHNIQUES = {"T1557", "T1550.004", "T1528", "T1078.004", "T1114.002"}


def _fixture_records() -> list[identity.LogRecord]:
    return [identity.LogRecord(e.key, e.table, e.body) for e in logstore.load_events()]


def _run(client: TestClient, users: Users, target_id: int, chain_id: str = "chain-aitm"):  # type: ignore[no-untyped-def]
    return client.post(
        f"/killchain/chains/{chain_id}/run",
        json={"target_id": target_id},
        headers=users.headers("operator"),
    )


# --- fixtures load and are safe ----------------------------------------------


def test_chains_load_and_every_token_theft_stage_is_emulated() -> None:
    cs = chains.load_chains()
    assert {c.id for c in cs.chains} == {
        "chain-aitm",
        "chain-devicecode",
        "chain-consent",
        "chain-helpdesk-reset",
        "chain-mfa-fatigue",
        "chain-quishing",
        "chain-spray-helpdesk",
        "chain-sim-swap",
    }
    for c in cs.chains:
        for s in c.stages:
            if s.attack_id in chains.MUST_BE_EMULATED:
                assert s.emulated, (c.id, s.order)


def test_loader_refuses_a_live_token_theft_stage() -> None:
    raw = json.loads(chains.chains_path().read_text(encoding="utf-8"))
    tampered = copy.deepcopy(raw)
    stage = next(s for s in tampered["chains"][0]["stages"] if s["attack_id"] == "T1557")
    stage["emulated"] = False
    with pytest.raises(chains.ChainError, match="must be emulated"):
        chains.parse(tampered)


def test_synthetic_events_load_with_labels_stripped_from_bodies() -> None:
    events = logstore.load_events()
    assert any(e.label == "positive" for e in events)
    assert any(e.label == "negative" for e in events)
    for e in events:
        assert not any(k.startswith("_") for k in e.body)


def test_every_chain_citation_resolves() -> None:
    from app.modules.killchain import service

    for chain in service.list_chains():
        for stage in chain.stages:
            for d in stage.detections:
                assert d.resolved and d.kql, f"{chain.id} stage {stage.order} cites {d.id}"
    aitm = next(c for c in service.list_chains() if c.id == "chain-aitm")
    click = next(s for s in aitm.stages if s.attack_id == "T1566.002")
    # det-newdomain-click comes from identity_detections_extra.json (proxy telemetry): it has a
    # production query but no offline evaluator, since the synthetic store holds no proxy logs.
    [newdomain] = click.detections
    assert newdomain.id == "det-newdomain-click" and not newdomain.local_evaluator


def test_unknown_detection_id_is_shown_unresolved() -> None:
    from app.modules.killchain import service

    view = service.detection_view("det-not-defined-anywhere")
    assert not view.resolved and not view.kql


def test_extra_detections_merge_into_the_registry() -> None:
    by_id = identity.load_detections().by_id()
    extra = {"det-newdomain-click", "det-impersonation", "det-lookalike-domain"}
    assert extra <= set(by_id)
    assert {by_id[i].source for i in extra} == {"fixtures/identity_detections_extra.json"}
    assert by_id["det-token-replay"].source == "fixtures/identity_detections.json"


def test_duplicate_ids_across_detection_files_are_rejected(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from app.core.config import get_settings

    fixtures = get_settings().fixtures_dir
    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    a.write_text((fixtures / "identity_detections.json").read_text(encoding="utf-8"), "utf-8")
    raw = json.loads((fixtures / "identity_detections_extra.json").read_text(encoding="utf-8"))
    raw["detections"][0]["id"] = "det-token-replay"
    b.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(identity.IdentityDetectionError, match="det-token-replay"):
        identity.load_detections([a, b])


# --- detections --------------------------------------------------------------


DETECTIONS = identity.load_detections().detections
EVALUATED = [d for d in DETECTIONS if d.id in identity.EVALUATORS]


def test_every_identity_log_detection_has_an_offline_evaluator() -> None:
    # The M8 identity set runs against the synthetic sign-in/audit store. The supplementary
    # mail/proxy detections are production-query-only: there is no such telemetry offline.
    core = {d.id for d in DETECTIONS if d.source == identity.SOURCE}
    assert core and core <= set(identity.EVALUATORS)


@pytest.mark.parametrize("det", EVALUATED, ids=lambda d: d.id)
def test_detection_fires_on_its_positives_and_not_on_negatives(det) -> None:  # type: ignore[no-untyped-def]
    events = logstore.load_events()
    fired = identity.evaluate(det.id, _fixture_records())
    assert fired is not None, f"{det.id} has no local evaluator"
    positives = {e.key for e in events if e.label == "positive" and e.detection_id == det.id}
    negatives = {e.key for e in events if e.label == "negative"}
    assert positives <= fired, f"{det.id} missed {positives - fired}"
    assert not (fired & negatives), f"{det.id} fired on negatives {fired & negatives}"


@pytest.mark.parametrize("det", [d for d in DETECTIONS if d.sigma_rule], ids=lambda d: d.id)
def test_identity_sigma_rule_is_valid_yaml_and_agrees_with_evaluator(det) -> None:  # type: ignore[no-untyped-def]
    text = identity.sigma_yaml(det)
    assert text is not None
    doc = yaml.safe_load(text)
    assert doc["title"] == det.sigma_rule.title and "condition" in doc["detection"]
    assert det.source in doc["author"]
    if det.id not in identity.EVALUATORS:
        return  # production-query-only: valid YAML, but nothing offline to agree with
    records = _fixture_records()
    assert identity.sigma_fired(det.sigma_rule, records) == identity.evaluate(det.id, records)


def test_sigma_condition_parser() -> None:
    from app.modules.bianca.catalog import SigmaRuleSpec

    rule = SigmaRuleSpec(
        title="t",
        logsource={"product": "azure", "service": "signinlogs"},
        detection={
            "sel": {"AuthenticationProtocol": "deviceCode"},
            "allow": {"UserPrincipalName|endswith": "svc@greyholdings.example"},
            "condition": "sel and not (allow)",
        },
    )
    hit = identity.LogRecord("a", "SigninLogs", {"AuthenticationProtocol": "DEVICECODE"})
    allowed = identity.LogRecord(
        "b",
        "SigninLogs",
        {"AuthenticationProtocol": "deviceCode", "UserPrincipalName": "svc@greyholdings.example"},
    )
    other_table = identity.LogRecord("c", "AuditLogs", {"AuthenticationProtocol": "deviceCode"})
    assert identity.sigma_fired(rule, [hit, allowed, other_table]) == {"a"}
    bad = rule.model_copy(update={"detection": {"sel": {}, "condition": "sel | count() > 5"}})
    with pytest.raises(identity.SigmaUnsupported):
        identity.sigma_matches(bad, hit)


def test_hosting_asn_watchlist_is_configurable() -> None:
    records = _fixture_records()
    none = identity.evaluate("det-hosting-asn", records, identity.EvalContext(frozenset()))
    assert none == set()


# --- running a chain ---------------------------------------------------------


def test_chain_run_is_gated_audited_and_emits_synthetic_events(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    r = _run(client, users, world.in_scope_id)
    assert r.status_code == 200, r.text
    run = r.json()
    assert run["mode"] == "emulated" and run["events_appended"] > 0
    by_order = {s["order"]: s for s in run["stages"]}
    chain = chains.load_chains().by_id()["chain-aitm"]
    for st in chain.stages:
        res = by_order[st.order]
        assert res["executed"] == st.emulated
        if not st.emulated:
            assert res["events"] == []
    relay = next(s for s in run["stages"] if s["attack_id"] == "T1557")
    assert relay["events"] and {"det-token-replay", "det-hosting-asn"} <= set(relay["caught_by"])

    ev = session.exec(select(AuditEvent).where(AuditEvent.action == "chain.run")).one()
    assert ev.payload_json["mode"] == "emulated"
    assert ev.payload_json["run_id"] == run["id"] and ev.payload_json["channel"] == "email"
    rows = session.exec(
        select(SyntheticLogEvent).where(SyntheticLogEvent.chain_run_id == run["id"])
    ).all()
    assert len(rows) == run["events_appended"]
    assert all(r.source == "chain" and r.fixture_label == "positive" for r in rows)


def test_out_of_scope_chain_run_is_refused_and_leaves_no_trace(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    r = _run(client, users, world.out_of_scope_id)
    assert r.status_code == 403
    assert r.json()["detail"]["reason"] == "out_of_scope_target"
    refused = session.exec(select(AuditEvent).where(AuditEvent.action == "gate.refused")).one()
    assert refused.payload_json["requested_action"] == "chain.run"
    assert session.exec(select(ChainRun)).all() == []
    assert session.exec(select(SyntheticLogEvent)).all() == []


def test_kill_switch_stops_chain_runs(client: TestClient, users: Users, world: World) -> None:
    client.post(
        f"/commissions/{world.commission_id}/kill-switch",
        json={"engaged": True},
        headers=users.headers("lead"),
    )
    r = _run(client, users, world.in_scope_id)
    assert r.status_code == 403 and r.json()["detail"]["reason"] == "kill_switch"


def test_observer_cannot_run_and_unknown_chain_is_404(
    client: TestClient, users: Users, world: World
) -> None:
    r = client.post(
        "/killchain/chains/chain-aitm/run",
        json={"target_id": world.in_scope_id},
        headers=users.headers("observer"),
    )
    assert r.status_code == 403
    assert _run(client, users, world.in_scope_id, "chain-nope").status_code == 404


def test_baseline_loads_once_and_never_fires(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    _run(client, users, world.in_scope_id, "chain-consent")
    _run(client, users, world.in_scope_id, "chain-devicecode")
    baseline = session.exec(
        select(SyntheticLogEvent).where(SyntheticLogEvent.source == "baseline")
    ).all()
    assert len(baseline) == len(logstore.baseline())
    logs = client.get(
        f"/killchain/engagements/{world.engagement_id}/logs", headers=users.headers("observer")
    ).json()
    assert all(e["fired"] == [] for e in logs if e["source"] == "baseline")
    assert any(e["fired"] for e in logs if e["source"] == "chain")


def test_identity_panel_fires_only_after_a_run(
    client: TestClient, users: Users, world: World
) -> None:
    url = f"/bianca/engagements/{world.engagement_id}/identity"
    before = client.get(url, headers=users.headers("observer")).json()
    assert all(d["fired_event_ids"] == [] for d in before["detections"])
    _run(client, users, world.in_scope_id)
    after = {
        d["detection"]["id"]: d
        for d in client.get(url, headers=users.headers("lead")).json()["detections"]
    }
    assert after["det-token-replay"]["fired_event_ids"]
    assert after["det-anomalous-token"]["fired_event_ids"]
    assert after["det-consent"]["fired_event_ids"] == []  # the consent chain was not run
    consent = after["det-consent"]["detection"]
    assert consent["sigma_yaml"] and consent["kql"].startswith("AuditLogs")


def test_coverage_heatmap_includes_new_techniques(
    client: TestClient, users: Users, world: World
) -> None:
    url = f"/bianca/engagements/{world.engagement_id}/coverage"
    cells = {
        c["technique"]: c for c in client.get(url, headers=users.headers("lead")).json()["cells"]
    }
    assert set(cells) >= NEW_TECHNIQUES
    assert all(cells[t]["exercised"] == 0 for t in NEW_TECHNIQUES)
    assert cells["T1528"]["has_sigma"] and cells["T1557"]["detection_ready"]
    assert cells["T1114.002"]["tactic"] == "collection"

    _run(client, users, world.in_scope_id)
    after = client.get(url, headers=users.headers("lead")).json()
    cells = {c["technique"]: c for c in after["cells"]}
    assert cells["T1557"]["exercised"] == 1 and cells["T1528"]["exercised"] == 0
    assert "collection" in after["tactics"] and "credential-access" in after["tactics"]


@pytest.mark.parametrize(
    "chain_id", ["chain-aitm", "chain-devicecode", "chain-consent", "chain-helpdesk-reset"]
)
def test_every_emulated_stage_is_caught_by_a_cited_detection(
    client: TestClient, users: Users, world: World, chain_id: str
) -> None:
    run = _run(client, users, world.in_scope_id, chain_id).json()
    for stage in run["stages"]:
        if stage["emulated"]:
            assert stage["caught_by"], f"{chain_id} stage {stage['order']} not caught"
        else:
            assert stage["caught_by"] == []
