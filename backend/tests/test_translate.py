"""The Translator: Sigma rules as KQL, SPL and Elastic queries."""

from __future__ import annotations

from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from app.modules.bianca import identity, sigma, translate
from app.modules.bianca.catalog import load_catalog
from app.modules.killchain import logstore
from tests.conftest import Users, World
from tests.norman_helpers import assemble, launch_ok

CTX = {
    "landing_path": "/norman/training/abc",
    "vip_names": ["Marguerite Vasseur", "Hugo Delacroix"],
    "org_domains": ["greyholdings.example"],
}
CATALOG = [t for t in load_catalog().techniques if t.sigma_rule is not None]
IDENTITY = [d for d in identity.load_detections().detections if d.sigma_rule is not None]


def _rendered(t: Any) -> dict[str, Any]:
    text = sigma.render(t.sigma_rule, attack_id=t.attack_id, scope=1, context=CTX)
    return yaml.safe_load(text)  # type: ignore[no-any-return]


@pytest.mark.parametrize("t", CATALOG, ids=lambda t: t.attack_id)
def test_every_catalog_rule_translates_or_says_why(t: Any) -> None:
    tr = translate.translate(_rendered(t))
    if "|" in str(t.sigma_rule.detection.get("condition", "")):
        assert tr.kql is None and tr.esql is None and tr.note and "aggregation" in tr.note
        return
    assert tr.kql and "| where " in tr.kql
    assert tr.splunk and tr.splunk.startswith("search ")
    assert tr.elastic
    assert tr.esql and tr.esql.startswith("FROM ") and "\n| WHERE " in tr.esql
    assert "{{" not in tr.kql + tr.splunk + tr.elastic + tr.esql


@pytest.mark.parametrize("det", IDENTITY, ids=lambda d: d.id)
def test_tree_agrees_with_the_sigma_matcher_on_the_synthetic_events(det: Any) -> None:
    """The translator reads each rule exactly as the Sigma matcher does."""
    rule = yaml.safe_load(identity.sigma_yaml(det) or "")
    tree = translate.parse(rule)
    for e in logstore.load_events():
        record = identity.LogRecord(e.key, e.table, e.body)
        table = identity.SIGMA_SERVICE_TABLES.get(str(rule["logsource"].get("service", "")))
        if table is not None and e.table != table:
            continue
        assert translate.evaluate(tree, e.body) == identity.sigma_matches(det.sigma_rule, record)


def test_clickfix_rule_maps_fields_per_backend() -> None:
    tr = translate.translate(_rendered(load_catalog().by_id()["T1204.004"]))
    assert tr.kql is not None and tr.splunk is not None and tr.elastic is not None
    assert tr.kql.startswith("DeviceProcessEvents\n| where ")
    assert 'InitiatingProcessFolderPath endswith "\\\\explorer.exe"' in tr.kql
    assert "Sysmon/Operational" in tr.splunk and 'ParentImage="*\\\\explorer.exe"' in tr.splunk
    assert "process.parent.executable:*\\\\explorer.exe" in tr.elastic
    assert tr.esql is not None and tr.esql.startswith("FROM logs-endpoint.events.process-*")
    assert 'ENDS_WITH(process.parent.executable, "\\\\explorer.exe")' in tr.esql
    assert tr.note is None


def test_negation_and_lists() -> None:
    tr = translate.translate(_rendered(load_catalog().by_id()["T1656"]))
    assert tr.kql is not None and "not(" in tr.kql and " or " in tr.kql
    assert tr.splunk is not None and "NOT " in tr.splunk
    assert tr.elastic is not None and "AND NOT " in tr.elastic
    assert tr.esql is not None and "AND NOT (" in tr.esql
    assert tr.note and "placeholder" in tr.note


def test_numeric_modifier() -> None:
    tr = translate.translate(_rendered(load_catalog().by_id()["T1566.002"]))
    assert tr.kql is not None and "dest_domain_age_days < 30" in tr.kql
    assert tr.splunk is not None and "dest_domain_age_days<30" in tr.splunk
    assert tr.elastic is not None and "dest_domain_age_days:<30" in tr.elastic
    assert tr.esql is not None and "dest_domain_age_days < 30" in tr.esql


@pytest.mark.parametrize(
    "detection,match",
    [
        ({"sel": {"a|re": "x"}, "condition": "sel"}, "modifier"),
        ({"sel": {"a": "x"}, "condition": "other"}, "unknown selection"),
        ({"sel": {"a": "x"}, "condition": "(sel"}, "unbalanced|end"),
    ],
)
def test_unsupported_rules_are_refused(detection: dict[str, Any], match: str) -> None:
    with pytest.raises(translate.TranslationUnsupported, match=match):
        translate.parse({"detection": detection})


def test_artifacts_and_identity_detections_carry_translations(
    client: TestClient, users: Users, world: World
) -> None:
    cid = assemble(client, users, world)
    launch_ok(client, users, world, cid)
    arts = client.post(
        f"/bianca/campaigns/{cid}/artifacts", headers=users.headers("operator")
    ).json()["artifacts"]
    with_sigma = [a for a in arts if a["sigma_rule"]]
    assert with_sigma and all(a["translations"]["kql"] for a in with_sigma)
    assert all(a["translations"] is None for a in arts if not a["sigma_rule"])

    chains = client.get("/killchain/chains", headers=users.headers("observer")).json()
    dets = [d for c in chains for s in c["stages"] for d in s.get("detections", [])]
    consent = next(d for d in dets if d["id"] == "det-consent")
    assert consent["translations"]["splunk"].startswith('search sourcetype="azure:monitor:aad"')
