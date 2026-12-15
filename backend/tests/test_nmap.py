"""M9 feature C — the Nmap recon connector (mock, synthetic scan) enriching the Approach."""

from __future__ import annotations

import socket
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.connectors import CompositeOsintConnector, get_osint_connector, real
from app.connectors.base import OsintConnector, TargetRef
from app.connectors.nmap import MockNmapConnector, parse_service_value
from app.core.config import get_settings
from tests.conftest import Clock, Users, World

ORG = TargetRef(
    target_id=1,
    name="Grey Holdings plc",
    kind="org",
    org="Grey Holdings plc",
    attributes={"domain": "greyholdings.example"},
)


def _mock() -> MockNmapConnector:
    return MockNmapConnector(get_settings().fixtures_dir)


def test_mock_nmap_is_an_osint_connector() -> None:
    assert isinstance(_mock(), OsintConnector)


def test_mock_nmap_reads_the_synthetic_scan_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_network(*_a: object, **_k: object) -> None:
        raise AssertionError("connector attempted a network call")

    monkeypatch.setattr(socket, "socket", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    findings = _mock().collect(ORG)
    services = [f for f in findings if f.data_type == "exposed_service"]
    notes = [f for f in findings if f.data_type == "surface_note"]
    assert len(services) == 5 and len(notes) == 2
    assert all(f.citation and "synthetic" in f.citation for f in findings)
    # Every host is on an RFC 5737 documentation range.
    for f in services:
        parsed = parse_service_value(f.value)
        assert parsed is not None
        assert parsed[0].ip.startswith(("192.0.2.", "198.51.100.", "203.0.113."))


def test_mock_nmap_ignores_people_and_other_domains() -> None:
    person = TargetRef(1, "Marguerite Vasseur", "person", "Grey Holdings plc", {})
    other = TargetRef(2, "Other plc", "org", "Other plc", {"domain": "other.example"})
    assert _mock().collect(person) == [] and _mock().collect(other) == []


def test_default_connector_composes_people_osint_and_nmap() -> None:
    c = get_osint_connector()
    assert isinstance(c, CompositeOsintConnector)
    assert c.name == "mock-osint+mock-nmap"


def test_nmap_can_be_turned_off_and_real_adapter_is_a_stub(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("JACKAL_NMAP_CONNECTOR", "off")
    assert get_osint_connector().name == "mock-osint"
    monkeypatch.setenv("JACKAL_NMAP_CONNECTOR", "nmap")
    with pytest.raises(real.ConnectorNotConfiguredError):
        get_osint_connector().collect(ORG)


def test_collect_enriches_the_org_attack_surface(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    lead = users.headers("lead")
    org = client.post(
        f"/engagements/{world.engagement_id}/targets",
        json={
            "kind": "org",
            "name": "Grey Holdings plc",
            "org": "Grey Holdings plc",
            "attributes": {"domain": "greyholdings.example"},
        },
        headers=lead,
    ).json()
    c = client.post(
        f"/engagements/{world.engagement_id}/commissions",
        json={
            "roe_text": "osint only",
            "allowlist": [org["id"]],
            "channels": ["osint"],
            "valid_from": (clock.now - timedelta(hours=1)).isoformat(),
            "valid_to": (clock.now + timedelta(days=1)).isoformat(),
        },
        headers=users.headers("operator"),
    ).json()
    client.post(f"/commissions/{c['id']}/sign", headers=lead)

    empty = client.get(f"/targets/{org['id']}/attack-surface", headers=lead).json()
    assert empty["hosts"] == [] and empty["collected_at"] is None

    r = client.post(f"/targets/{org['id']}/collect", headers=users.headers("operator"))
    assert r.status_code == 200, r.text
    types = {i["data_type"] for i in r.json()["dossier"]["items"]}
    assert {"exposed_service", "surface_note"} <= types

    surface = client.get(f"/targets/{org['id']}/attack-surface", headers=lead).json()
    assert [h["hostname"] for h in surface["hosts"]] == [
        "mail.greyholdings.example",
        "vpn.greyholdings.example",
        "www.greyholdings.example",
    ]
    mail = surface["hosts"][0]
    assert [p["port"] for p in mail["ports"]] == [25, 443]
    assert "DMARC p=none" in mail["ports"][0]["note"]
    assert any("det-impersonation" in n["detections"] for n in surface["notes"])


def test_collect_on_out_of_scope_org_is_refused(
    client: TestClient, users: Users, world: World
) -> None:
    r = client.post(f"/targets/{world.out_of_scope_id}/collect", headers=users.headers("operator"))
    assert r.status_code == 403 and r.json()["detail"]["reason"] == "out_of_scope_target"
