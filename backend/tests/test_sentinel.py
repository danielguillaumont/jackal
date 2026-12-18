"""Microsoft Sentinel export: every rule is one Sentinel would accept, and says what it changed."""

from __future__ import annotations

import io
import json
import re
import zipfile
from dataclasses import replace

import pytest

from app.core import config
from app.modules.bianca import identity, sentinel, sigma_pack

DURATION = re.compile(r"^P(\d+D)?(T(\d+H)?(\d+M)?)?$")
SENTINEL_TACTICS = {
    "Reconnaissance",
    "ResourceDevelopment",
    "InitialAccess",
    "Execution",
    "Persistence",
    "PrivilegeEscalation",
    "DefenseEvasion",
    "CredentialAccess",
    "Discovery",
    "LateralMovement",
    "Collection",
    "Exfiltration",
    "CommandAndControl",
    "Impact",
}


@pytest.fixture
def built() -> list[sentinel.Rule]:
    return sentinel.rules()


def test_every_entra_detection_exports(built: list[sentinel.Rule]) -> None:
    with_block = {d.id for d in identity.load_detections().detections if d.sentinel}
    assert {r.detection_id for r in built} == with_block
    assert len(with_block) == 13


def test_rules_fit_sentinel_limits(built: list[sentinel.Rule]) -> None:
    for r in built:
        p = r.properties
        assert DURATION.match(p["queryFrequency"]) and DURATION.match(p["queryPeriod"])
        freq, period = (sentinel.parse_duration(p[k]) for k in ("queryFrequency", "queryPeriod"))
        assert 300 <= freq <= period <= 14 * 86400, r.detection_id
        grouping = p["incidentConfiguration"]["groupingConfiguration"]["lookbackDuration"]
        assert 300 <= sentinel.parse_duration(grouping) <= 7 * 86400
        assert p["severity"] in {"Informational", "Low", "Medium", "High"}
        assert set(p["tactics"]) <= SENTINEL_TACTICS and p["tactics"]
        assert all(re.fullmatch(r"T\d{4}", t) for t in p["techniques"])
        assert sentinel.lookback_seconds(p["query"]) <= 14 * 86400


def test_query_period_covers_the_query_window(built: list[sentinel.Rule]) -> None:
    for r in built:
        window = sentinel.lookback_seconds(r.properties["query"])
        assert sentinel.parse_duration(r.properties["queryPeriod"]) >= window, r.detection_id


def test_entity_columns_are_in_the_query_output(built: list[sentinel.Rule]) -> None:
    for r in built:
        columns = sentinel.output_columns(r.properties["query"])
        for mapping in r.properties["entityMappings"]:
            for field in mapping["fieldMappings"]:
                assert field["columnName"] in columns, (r.detection_id, field)


def test_output_columns_reads_project_and_summarize() -> None:
    assert sentinel.output_columns("T\n| project A, B = tostring(x), C") == {"A", "B", "C"}
    assert sentinel.output_columns(
        "T\n| summarize N = count(), S = make_set(x) by U, bin(TimeGenerated, 5m)\n| where N > 1"
    ) == {"N", "S", "U"}
    with pytest.raises(sentinel.SentinelExportError):
        sentinel.output_columns("T | where x")


def test_long_baselines_are_shortened_and_say_so(built: list[sentinel.Rule]) -> None:
    by_id = {r.detection_id: r for r in built}
    r = by_id["det-signin-after-reset"]
    assert "ago(30d)" not in r.properties["query"] and "ago(14d)" in r.properties["query"]
    assert r.notes and "14 days" in r.properties["description"]


def test_hosting_asn_rule_is_disabled_until_a_real_watchlist_is_set(
    built: list[sentinel.Rule], monkeypatch: pytest.MonkeyPatch
) -> None:
    r = next(r for r in built if r.detection_id == "det-hosting-asn")
    assert not r.enabled and "JACKAL_HOSTING_ASNS" in r.notes[0]
    assert "<hosting_asns>" not in r.properties["query"]

    s = replace(config.get_settings(), hosting_asns=[16509, 14061, 65001])
    monkeypatch.setattr(sentinel, "get_settings", lambda: s)
    det = identity.load_detections().by_id()["det-hosting-asn"]
    live = sentinel.build_rule(det)
    assert live.enabled and "dynamic([14061, 16509])" in live.properties["query"]


def test_rule_ids_are_stable(built: list[sentinel.Rule]) -> None:
    again = {r.detection_id: r.rule_id for r in sentinel.rules()}
    assert {r.detection_id: r.rule_id for r in built} == again
    assert len(set(again.values())) == len(again)


def test_arm_template_shape_and_escaping(built: list[sentinel.Rule]) -> None:
    template = sentinel.arm_template(built)
    assert set(template["parameters"]) == {"workspace"}
    for res in template["resources"]:
        assert res["kind"] == "Scheduled" and res["apiVersion"] == sentinel.API_VERSION
        assert res["name"].startswith("[concat(parameters('workspace')")
    assert sentinel._arm_literal({"a": ["[x]", "y"]}) == {"a": ["[[x]", "y"]}

    def strings(v: object) -> list[str]:
        if isinstance(v, str):
            return [v]
        if isinstance(v, dict):
            return [s for x in v.values() for s in strings(x)]
        if isinstance(v, list):
            return [s for x in v for s in strings(x)]
        return []

    for res in template["resources"]:
        for text in strings(res["properties"]):
            assert not text.startswith("[") or text.startswith("[[")


def test_detection_without_mapped_tactic_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sentinel, "TACTICS", {})
    det = identity.load_detections().by_id()["det-password-spray"]
    with pytest.raises(sentinel.SentinelExportError, match="no Sentinel tactic"):
        sentinel.build_rule(det)


def test_pack_ships_the_sentinel_templates() -> None:
    files = sigma_pack.build()
    deploy = json.loads(files["sentinel/azuredeploy.json"])
    assert len(deploy["resources"]) == 13
    assert all(f"sentinel/rules/{r.detection_id}.json" in files for r in sentinel.rules())
    manifest = json.loads(files["manifest.json"])
    assert "sentinel/azuredeploy.json" in manifest["files"]
    with zipfile.ZipFile(io.BytesIO(sigma_pack.to_zip(files))) as zf:
        assert "jackal-detections/sentinel/azuredeploy.json" in zf.namelist()


def test_committed_sentinel_rules_are_current() -> None:
    """deploy/sentinel/ is what 'Deploy to Azure' deploys: it must match the detections."""
    import importlib.util
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location(
        "export_sentinel", root / "scripts" / "export_sentinel.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.main(["--check"]) == 0, "run `python scripts/export_sentinel.py` and commit it"
