"""Sigma v2 correlation rules: parsed, executed, and held to the hand-written evaluators."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import yaml

from app.modules.bianca import correlation, identity, sigma_pack, testfire
from app.modules.bianca.identity import EvalContext, LogRecord
from app.modules.killchain.logstore import load_events
from tests.test_identity_scale import _random_logs

ROOT = Path(__file__).resolve().parents[2]
CORRELATED = [d for d in identity.load_detections().detections if d.sigma_correlation]


def _records() -> list[LogRecord]:
    return [LogRecord(e.key, e.table, e.body) for e in load_events()]


@pytest.mark.parametrize("det", CORRELATED, ids=lambda d: d.id)
def test_correlation_matches_the_evaluator_on_the_fixture(det: identity.IdentityDetection) -> None:
    assert det.sigma_correlation is not None
    bases, corr = correlation.parse(det.sigma_correlation)
    records = _records()
    hits = correlation.run(bases, corr, records)
    assert hits and hits == identity.evaluate(det.id, records, EvalContext.from_settings())


@pytest.mark.parametrize("seed", range(12))
def test_correlations_match_the_evaluators_on_random_logs(seed: int) -> None:
    records = _random_logs(seed)
    ctx = EvalContext.from_settings()
    for det in CORRELATED:
        assert det.sigma_correlation is not None
        bases, corr = correlation.parse(det.sigma_correlation)
        assert correlation.run(bases, corr, records) == identity.evaluate(det.id, records, ctx)


def test_random_logs_trip_every_correlation() -> None:
    hit = set()
    for seed in range(12):
        records = _random_logs(seed)
        for det in CORRELATED:
            assert det.sigma_correlation is not None
            if correlation.run(*correlation.parse(det.sigma_correlation), records):
                hit.add(det.id)
    assert hit == {d.id for d in CORRELATED}


def _r(key: str, table: str, **body: object) -> LogRecord:
    return LogRecord(key, table, dict(body))


def test_temporal_unordered_and_timespans() -> None:
    raw = {
        "rules": [
            {
                "name": "a",
                "title": "a",
                "logsource": {"service": "signinlogs"},
                "detection": {"s": {"ResultType": 1}, "condition": "s"},
            },
            {
                "name": "b",
                "title": "b",
                "logsource": {"service": "signinlogs"},
                "detection": {"s": {"ResultType": 2}, "condition": "s"},
            },
        ],
        "correlation": {
            "title": "a and b",
            "correlation": {
                "type": "temporal",
                "rules": ["a", "b"],
                "group-by": ["UserPrincipalName"],
                "timespan": "5m",
            },
        },
    }
    bases, corr = correlation.parse(raw)
    rows = [
        _r(
            "1",
            "SigninLogs",
            TimeGenerated="2026-12-01T10:04:00Z",
            UserPrincipalName="u",
            ResultType=2,
        ),
        _r(
            "2",
            "SigninLogs",
            TimeGenerated="2026-12-01T10:00:00Z",
            UserPrincipalName="u",
            ResultType=1,
        ),
        _r(
            "3",
            "SigninLogs",
            TimeGenerated="2026-12-01T10:00:00Z",
            UserPrincipalName="v",
            ResultType=1,
        ),
        _r(
            "4",
            "SigninLogs",
            TimeGenerated="2026-12-01T10:30:00Z",
            UserPrincipalName="v",
            ResultType=2,
        ),
    ]
    # Unordered: u has a and b within 5m, so both fire; v has them 30m apart.
    assert correlation.run(bases, corr, rows) == {"1", "2"}
    ordered = copy.deepcopy(raw)
    ordered["correlation"]["correlation"]["rules"] = ["b", "a"]
    ordered["correlation"]["correlation"]["type"] = "temporal_ordered"
    assert correlation.run(*correlation.parse(ordered), rows) == set()  # a came first
    assert correlation.timespan_seconds("2h") == 7200


@pytest.mark.parametrize(
    ("patch", "message"),
    [
        ({"type": "nope"}, "type must be"),
        ({"rules": ["missing"]}, "must name the base rules"),
        ({"timespan": "15 minutes"}, "timespan"),
        ({"condition": {}}, "exactly one of"),
        ({"condition": {"gte": 3}}, "needs condition.field"),
    ],
)
def test_bad_correlations_are_refused(patch: dict, message: str) -> None:  # type: ignore[type-arg]
    det = next(d for d in CORRELATED if d.id == "det-password-spray")
    raw = copy.deepcopy(det.sigma_correlation)
    assert raw is not None
    raw["correlation"]["correlation"].update(patch)
    with pytest.raises(correlation.CorrelationError, match=message):
        correlation.parse(raw)


def test_exported_correlation_yaml_round_trips() -> None:
    files = sigma_pack.build()
    docs = list(yaml.safe_load_all(files["rules/identity/det-mfa-reset-register.yml"]))
    *bases, corr = docs
    raw = {
        "rules": [{k: v for k, v in b.items() if k not in ("id", "author", "date")} for b in bases],
        "correlation": corr,
    }
    parsed_bases, parsed = correlation.parse(raw)
    assert parsed.type == "temporal_ordered"
    assert parsed.aliases["user"]["jackal_admin_reset"] == "TargetResources.userPrincipalName"
    records = _records()
    assert correlation.run(parsed_bases, parsed, records) == identity.evaluate(
        "det-mfa-reset-register", records, EvalContext.from_settings()
    )


def test_test_fire_reports_sigma_agreement() -> None:
    report = testfire.run((ROOT / "fixtures" / "synthetic_signin_events.json").read_bytes())
    by_id = {d.id: d for d in report.detections}
    for det in ("det-password-spray", "det-mfa-fatigue", "det-mfa-reset-register", "det-consent"):
        assert by_id[det].sigma_agrees is True, det
        assert by_id[det].sigma_rows == by_id[det].fired_rows
    assert by_id["det-token-replay"].sigma_agrees is None
    assert json.loads(report.model_dump_json())["detections"][0]["sigma_agrees"] is None
