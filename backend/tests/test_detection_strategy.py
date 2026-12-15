"""The ATT&CK v18 Detection-Strategy projection over the detection catalog."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.modules.bianca import detection_strategy as ds
from app.modules.bianca.catalog import load_catalog
from tests.conftest import Users


def test_every_catalog_technique_projects_to_a_strategy() -> None:
    strategies = ds.load_strategies()
    catalog = load_catalog()
    assert len(strategies) == len(catalog.techniques)
    for s in strategies:
        assert s.id == f"DS-{s.attack_id}"
        assert s.analytics, "every strategy has at least one analytic"
        for a in s.analytics:
            assert a.id == f"AN-{s.attack_id}"
            assert a.platforms and a.log_sources
            assert all(ls.channel for ls in a.log_sources)


def test_log_based_rule_exposes_log_sources_and_mutable_elements() -> None:
    s = ds.strategy_by_id("T1566.002")
    assert s is not None
    a = s.analytics[0]
    assert a.log_based is True
    assert a.platforms == ["Network"]
    assert a.log_sources[0].data_component == "Network Traffic Content"
    kinds = {m.field: m for m in a.mutable_elements}
    # The {{landing_path}} placeholder becomes a tunable selector.
    assert "landing_path" in kinds and kinds["landing_path"].kind == "selector"
    # The numeric domain-age cut-off becomes a tunable threshold carrying its default.
    assert kinds["dest_domain_age_days"].kind == "threshold"
    assert kinds["dest_domain_age_days"].current == "30"


def test_allowlist_placeholders_become_mutable_selectors() -> None:
    s = ds.strategy_by_id("T1656")
    assert s is not None
    fields = {m.field for m in s.analytics[0].mutable_elements}
    assert {"vip_names", "org_domains"} <= fields


def test_windows_process_rule_maps_platform_and_data_component() -> None:
    s = ds.strategy_by_id("T1204.004")
    assert s is not None
    a = s.analytics[0]
    assert a.platforms == ["Windows"]
    assert a.log_sources[0].data_component == "Process Creation"
    assert a.sigma_title


def test_out_of_band_technique_is_non_log_based() -> None:
    s = ds.strategy_by_id("T1589")  # gather victim identity info — collected off-network
    assert s is not None
    a = s.analytics[0]
    assert a.log_based is False
    assert a.mutable_elements == []
    assert len(a.log_sources) == len(load_catalog().by_id()["T1589"].expected_telemetry)


def test_endpoint_lists_strategies_and_requires_auth(client: TestClient, users: Users) -> None:
    assert client.get("/bianca/detection-strategies").status_code == 401
    r = client.get("/bianca/detection-strategies", headers=users.headers("observer"))
    assert r.status_code == 200
    assert {s["attack_id"] for s in r.json()} == {t.attack_id for t in load_catalog().techniques}


def test_endpoint_detail_and_404(client: TestClient, users: Users) -> None:
    ok = client.get("/bianca/detection-strategies/T1204.004", headers=users.headers("observer"))
    assert ok.status_code == 200 and ok.json()["id"] == "DS-T1204.004"
    missing = client.get("/bianca/detection-strategies/T9999", headers=users.headers("observer"))
    assert missing.status_code == 404
