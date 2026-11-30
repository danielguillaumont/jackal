"""Bianca: detection artifacts from the catalog fixture, Sigma YAML validity, coverage, trainer."""

from __future__ import annotations

import pytest
import yaml
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.models.audit import AuditEvent
from app.modules.bianca import sigma, trainer
from app.modules.bianca.catalog import load_catalog
from tests.conftest import Users, World
from tests.norman_helpers import advance, assemble, launch_ok
from tests.test_seed import load_seed

# --- catalog + Sigma ---------------------------------------------------------


def test_catalog_fixture_loads() -> None:
    cat = load_catalog()
    ids = [t.attack_id for t in cat.techniques]
    assert len(ids) == len(set(ids)) and ids
    assert {"T1566.002", "T1566.004", "T1598"} <= set(ids)


@pytest.mark.parametrize(
    "technique",
    [t for t in load_catalog().techniques if t.sigma_rule is not None],
    ids=lambda t: t.attack_id,
)
def test_every_catalog_sigma_rule_serializes_to_valid_yaml(technique) -> None:  # type: ignore[no-untyped-def]
    assert technique.sigma_rule is not None
    text = sigma.render(
        technique.sigma_rule,
        attack_id=technique.attack_id,
        scope=1,
        context={"landing_path": "/norman/training/x", "vip_names": ["A"], "org_domains": ["b"]},
    )
    doc = yaml.safe_load(text)
    assert doc["title"] == technique.sigma_rule.title
    assert "condition" in doc["detection"]
    assert f"attack.{technique.attack_id.lower()}" in doc["tags"]
    assert "{{" not in text, "all catalog placeholders should be filled from context"


def test_placeholder_expands_to_list() -> None:
    filled = sigma._fill({"a": "{{names}}", "b": "x-{{p}}"}, {"names": ["n1", "n2"], "p": 7})
    assert filled == {"a": ["n1", "n2"], "b": "x-7"}


def test_unknown_placeholder_is_left_visible() -> None:
    assert sigma._fill("{{missing}}", {}) == "{{missing}}"


def test_validator_rejects_rule_without_condition() -> None:
    with pytest.raises(sigma.SigmaValidationError):
        sigma.validate_sigma_yaml(
            "title: t\nid: x\nlogsource: {category: proxy}\ndetection: {sel: {}}\nlevel: low\n"
        )


# --- artifacts for a campaign --------------------------------------------------


def test_artifacts_generate_for_a_seeded_campaign(session: Session) -> None:
    seed = load_seed()
    fixture = seed.load_fixture()
    seed.seed_all(session, fixture)
    from app.models.campaign import Campaign
    from app.modules.bianca import service

    c = session.exec(
        select(Campaign).where(Campaign.name == fixture["demo_campaign"]["name"])
    ).one()
    arts = service.artifacts_for(session, c.id or 0)
    assert {a.mitre_technique for a in arts} == set(c.mitre_techniques_json) & set(
        load_catalog().by_id()
    )
    assert arts and all(a.expected_telemetry and a.awareness_lesson for a in arts)
    for a in arts:
        if a.sigma_rule:
            sigma.validate_sigma_yaml(a.sigma_rule)
    # Seed is idempotent: re-running does not duplicate artifacts.
    seed.seed_all(session, fixture)
    assert len(service.artifacts_for(session, c.id or 0)) == len(arts)


def test_generate_route_is_audited_and_mirror_pairs_red_blue(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    cid = assemble(client, users, world)
    launch_ok(client, users, world, cid)
    advance(client, users, cid, f"target:{world.in_scope_id}", "opened")
    advance(client, users, cid, f"target:{world.in_scope_id}", "clicked")

    before = client.get(f"/bianca/campaigns/{cid}/mirror", headers=users.headers("observer"))
    assert all(row["blue"] is None for row in before.json()["rows"])

    r = client.post(f"/bianca/campaigns/{cid}/artifacts", headers=users.headers("operator"))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["generated"] >= 1 and body["with_sigma"] >= 1
    sigma_texts = [a["sigma_rule"] for a in body["artifacts"] if a["sigma_rule"]]
    for text in sigma_texts:
        sigma.validate_sigma_yaml(text)
    link_rule = next(a for a in body["artifacts"] if a["mitre_technique"] == "T1566.002")
    assert "/norman/training/" in link_rule["sigma_rule"]  # landing path placeholder filled

    m = client.get(f"/bianca/campaigns/{cid}/mirror", headers=users.headers("observer")).json()
    assert m["rows"] and all(
        row["blue"] is not None for row in m["rows"] if row["technique"] in load_catalog().by_id()
    )
    assert m["rows"][0]["red"]["clicked"] == 1

    events = session.exec(
        select(AuditEvent).where(AuditEvent.action == "detection.generated")
    ).all()
    assert len(events) == 1

    # Regeneration replaces rather than duplicates.
    client.post(f"/bianca/campaigns/{cid}/artifacts", headers=users.headers("operator"))
    listed = client.get(f"/bianca/campaigns/{cid}/artifacts", headers=users.headers("lead"))
    assert len(listed.json()) == body["generated"]


def test_observer_cannot_generate(client: TestClient, users: Users, world: World) -> None:
    cid = assemble(client, users, world)
    r = client.post(f"/bianca/campaigns/{cid}/artifacts", headers=users.headers("observer"))
    assert r.status_code == 403


def test_coverage_heatmap_reflects_exercised_techniques(
    client: TestClient, users: Users, world: World
) -> None:
    eid = world.engagement_id
    cov = client.get(f"/bianca/engagements/{eid}/coverage", headers=users.headers("observer"))
    assert cov.status_code == 200
    before = {c["technique"]: c for c in cov.json()["cells"]}
    assert before["T1566.002"]["exercised"] == 0

    cid = assemble(client, users, world)
    launch_ok(client, users, world, cid)
    client.post(f"/bianca/campaigns/{cid}/artifacts", headers=users.headers("operator"))
    after = client.get(f"/bianca/engagements/{eid}/coverage", headers=users.headers("lead"))
    cells = {c["technique"]: c for c in after.json()["cells"]}
    assert cells["T1566.002"]["exercised"] == 1
    assert cells["T1566.002"]["detection_ready"] is True
    assert cells["T1566.004"]["exercised"] == 0
    from app.modules.killchain.chains import load_chains

    chain_tech = {st.attack_id for c in load_chains().chains for st in c.stages}
    expected = {t.attack_id for t in load_catalog().techniques} | chain_tech
    assert after.json()["total_techniques"] == len(expected)


def test_draft_campaign_does_not_count_as_exercised(
    client: TestClient, users: Users, world: World
) -> None:
    assemble(client, users, world)  # never launched
    cov = client.get(
        f"/bianca/engagements/{world.engagement_id}/coverage", headers=users.headers("lead")
    ).json()
    assert {c["technique"]: c["exercised"] for c in cov["cells"]}["T1566.002"] == 0


# --- trainer -----------------------------------------------------------------


def _real_ids(sample_id: str) -> list[str]:
    s = trainer.load_samples().by_id()[sample_id]
    return [f"{sample_id}:{i}" for i in range(len(s.detection_cues))]


def test_trainer_fixture_loads_with_sane_thresholds() -> None:
    ts = trainer.load_samples()
    assert ts.samples
    for s in ts.samples:
        assert 0 < s.scoring.min_cues_to_pass <= len(s.detection_cues)


def test_quiz_hides_tells_and_mixes_distractors(client: TestClient, users: Users) -> None:
    r = client.get("/bianca/trainer/samples/vt-001", headers=users.headers("observer"))
    assert r.status_code == 200
    quiz = r.json()
    assert "tell" not in r.text  # the explanations are only revealed after answering
    opts = {o["option_id"] for o in quiz["options"]}
    assert set(_real_ids("vt-001")) < opts  # distractors from other samples are mixed in
    assert quiz["transcript"][0]["speaker"] == "Caller"


def test_trainer_scores_all_cues_as_pass() -> None:
    res = trainer.score(trainer.load_samples(), "vt-001", _real_ids("vt-001"))
    assert res.hits == 4 and res.false_alarms == 0 and res.score == 4 and res.passed


def test_trainer_threshold_boundary() -> None:
    ts = trainer.load_samples()
    ids = _real_ids("vt-002")
    need = ts.by_id()["vt-002"].scoring.min_cues_to_pass
    assert trainer.score(ts, "vt-002", ids[:need]).passed
    below = trainer.score(ts, "vt-002", ids[: need - 1])
    assert not below.passed and below.missed == len(ids) - (need - 1)


def test_trainer_false_alarms_reduce_score() -> None:
    ts = trainer.load_samples()
    distractors = _real_ids("vt-002")[:1]
    res = trainer.score(ts, "vt-001", _real_ids("vt-001")[:3] + distractors)
    assert res.hits == 3 and res.false_alarms == 1 and res.score == 2 and not res.passed
    assert res.distractors_selected


def test_trainer_answer_route_scores_records_and_audits(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    r = client.post(
        "/bianca/trainer/samples/vt-001/answer",
        json={"selected": _real_ids("vt-001"), "engagement_id": world.engagement_id},
        headers=users.headers("observer"),
    )
    assert r.status_code == 200, r.text
    assert r.json()["passed"] is True
    assert all(c["tell"] for c in r.json()["cues"])  # tells revealed after answering
    stats = client.get(
        f"/bianca/engagements/{world.engagement_id}/trainer/stats", headers=users.headers("lead")
    ).json()
    assert stats == {"attempts": 1, "passed": 1, "pass_rate": 1.0, "mean_score": 4.0}
    assert session.exec(select(AuditEvent).where(AuditEvent.action == "trainer.scored")).one()


def test_trainer_rejects_unknown_option_and_sample(client: TestClient, users: Users) -> None:
    bad = client.post(
        "/bianca/trainer/samples/vt-001/answer",
        json={"selected": ["nope:9"]},
        headers=users.headers("operator"),
    )
    assert bad.status_code == 422
    missing = client.get("/bianca/trainer/samples/vt-999", headers=users.headers("operator"))
    assert missing.status_code == 404
