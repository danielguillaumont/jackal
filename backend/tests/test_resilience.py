"""The resilience score: weighted, honest about what was not measured."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.modules.debrief import resilience
from tests.conftest import Users, World


def _compute(**overrides: Any) -> resilience.Resilience:
    args: dict[str, Any] = {
        "sent": 0,
        "click_rate": 0.0,
        "report_rate": 0.0,
        "trainer_pass_rate": None,
        "ledger_detection_rate": None,
        "identity_stages": None,
        "drill_scores": [],
        "ai_held_bypassed": None,
        **overrides,
    }
    return resilience.compute(**args)


def test_nothing_measured_means_no_score() -> None:
    r = _compute()
    assert r.score is None and r.grade is None and r.components == []
    assert len(r.not_measured) == 5


def test_single_part_is_the_score() -> None:
    r = _compute(sent=10, click_rate=0.2, report_rate=0.6)
    assert r.score == 70 and r.grade == "fair"
    assert [c.key for c in r.components] == ["people"]


def test_weights_rescale_over_measured_parts() -> None:
    r = _compute(sent=10, click_rate=0.0, report_rate=1.0, ai_held_bypassed=(0, 10))
    # people 1.0 x 30, ai 0.0 x 20 -> 30 / 50
    assert r.score == 60


def test_all_parts() -> None:
    r = _compute(
        sent=20,
        click_rate=0.1,
        report_rate=0.7,
        trainer_pass_rate=0.8,
        ledger_detection_rate=0.5,
        drill_scores=[90, 70],
        ai_held_bypassed=(15, 5),
    )
    assert {c.key for c in r.components} == set(resilience.WEIGHTS)
    expected = (0.8 * 30 + 0.8 * 10 + 0.5 * 25 + 0.8 * 15 + 0.75 * 20) / 100
    assert r.score == round(expected * 100) and r.not_measured == []


def test_ledger_wins_over_identity_stages() -> None:
    with_ledger = _compute(ledger_detection_rate=0.2, identity_stages=(4, 4))
    assert with_ledger.score == 20 and "Ledger" in with_ledger.components[0].basis
    without = _compute(identity_stages=(3, 4))
    assert without.score == 75


@pytest.mark.parametrize(
    ("score", "grade"), [(80, "strong"), (79, "fair"), (60, "fair"), (59, "weak")]
)
def test_grade_bands(score: int, grade: str) -> None:
    assert resilience.grade(score) == grade


def test_score_reaches_the_debrief(client: TestClient, users: Users, world: World) -> None:
    eid = world.engagement_id
    client.post(
        f"/bianca/engagements/{eid}/ledger",
        json={"technique": "T1557", "outcome": "alerted", "minutes_to_detect": 3},
        headers=users.headers("operator"),
    )
    report = client.post(f"/engagements/{eid}/debriefs", headers=users.headers("lead")).json()
    res = report["report"]["resilience"]
    assert res["score"] == 100 and res["grade"] == "strong"
    assert "### Resilience score" in report["markdown"]
    exec_md = client.get(
        f"/debriefs/{report['id']}/report.md?audience=executive", headers=users.headers("lead")
    ).text
    assert "**Resilience score: 100/100 (strong).**" in exec_md
