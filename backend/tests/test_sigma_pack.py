"""The Sigma pack: every detection as deterministic, verifiable detection-as-code."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import zipfile
from datetime import date
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from app.modules.bianca import identity, sigma, sigma_pack, translate
from app.modules.bianca.catalog import load_catalog
from tests.conftest import Users

DAY = date(2026, 12, 17)
ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def pack() -> dict[str, str]:
    return sigma_pack.build(DAY)


CORRELATED = {
    d.id for d in identity.load_detections().detections if d.sigma_correlation is not None
}


def _is_correlation(path: str) -> bool:
    return any(path == f"rules/identity/{d}.yml" for d in CORRELATED)


def test_every_sigma_rule_is_exported_and_valid(pack: dict[str, str]) -> None:
    rules = {p: t for p, t in pack.items() if p.startswith("rules/")}
    dets = identity.load_detections().detections
    expected = (
        sum(1 for t in load_catalog().techniques if t.sigma_rule)
        + sum(1 for d in dets if d.sigma_rule)
        + len(CORRELATED)
    )
    assert len(rules) == expected
    assert {"det-password-spray", "det-mfa-fatigue", "det-mfa-reset-register"} == CORRELATED
    ids = []
    for path, text in rules.items():
        docs = list(yaml.safe_load_all(text))
        if _is_correlation(path):
            *bases, corr = docs
            names = {b["name"] for b in bases}
            assert set(corr["correlation"]["rules"]) == names, path
            for b in bases:
                sigma.validate_sigma_yaml(yaml.safe_dump(b))
            docs = [*bases, corr]
        else:
            sigma.validate_sigma_yaml(text)
        for doc in docs:
            assert doc["date"] == "2026-12-17", path
            assert any(t.startswith("attack.t") for t in doc["tags"]), path
            ids.append(doc["id"])
    assert len(ids) == len(set(ids))


def test_queries_match_the_translator(pack: dict[str, str]) -> None:
    for path, text in pack.items():
        if not (path.startswith("rules/") and path.endswith(".yml")) or _is_correlation(path):
            continue
        base = path[len("rules/") : -len(".yml")]
        t = translate.from_yaml(text)
        assert t is not None
        if t.kql is None:  # aggregation rules: Sigma only, with the reason in the manifest
            assert f"queries/{base}.kql" not in pack
            manifest = json.loads(pack["manifest.json"])
            entry = next(r for r in manifest["rules"] if r["path"] == path)
            assert entry["translation_note"].startswith("Not translated")
            continue
        assert pack[f"queries/{base}.kql"] == t.kql.rstrip() + "\n"
        assert f"queries/{base}.esql" in pack


def test_every_identity_detection_ships_its_production_kql(pack: dict[str, str]) -> None:
    for d in identity.load_detections().detections:
        assert pack[f"queries/identity/{d.id}.production.kql"].strip() == d.kql_text.strip()


def test_regression_tests_fire_and_stay_quiet(pack: dict[str, str]) -> None:
    events = json.loads(pack["tests/events.json"])
    expected = json.loads(pack["tests/expected.json"])
    assert set(expected) == set(identity.EVALUATORS)
    records = [identity.LogRecord(e["key"], e["table"], e["event"]) for e in events]
    ctx = identity.EvalContext.from_settings()
    for det, want in expected.items():
        assert want["fires_on"], det
        assert sorted(identity.evaluate(det, records, ctx) or ()) == want["fires_on"]
        assert want["quiet_on_baseline"] is True, det


def test_manifest_seals_every_file_and_lists_tuning(pack: dict[str, str]) -> None:
    manifest = json.loads(pack["manifest.json"])
    assert manifest["schema"] == "jackal.sigma_pack.v1"
    assert set(manifest["files"]) == set(pack) - {"manifest.json"}
    for path, digest in manifest["files"].items():
        assert hashlib.sha256(pack[path].encode()).hexdigest() == digest
    tuned = {r["path"]: r["placeholders"] for r in manifest["rules"] if r["placeholders"]}
    assert tuned["rules/initial-access/T1566.002_spearphishing-link.yml"] == ["landing_path"]
    assert "Tune before deploying" in pack["README.md"]
    spray = next(r for r in manifest["rules"] if r.get("detection_id") == "det-password-spray")
    assert spray["attack_ids"] == ["T1110.003"]
    assert spray["path"] == "rules/identity/det-password-spray.yml"
    assert spray["correlation"] == "value_count"
    replay = next(r for r in manifest["rules"] if r.get("detection_id") == "det-token-replay")
    assert replay["path"] is None and replay["correlation"] is None


def test_zip_is_deterministic(pack: dict[str, str]) -> None:
    a = sigma_pack.to_zip(pack)
    assert a == sigma_pack.to_zip(sigma_pack.build(DAY))
    names = zipfile.ZipFile(io.BytesIO(a)).namelist()
    assert "jackal-detections/manifest.json" in names
    rule = zipfile.ZipFile(io.BytesIO(a)).read(
        "jackal-detections/rules/initial-access/T1566.002_spearphishing-link.yml"
    )
    assert yaml.safe_load(rule)["level"]


def test_api_and_cli(client: TestClient, users: Users, tmp_path: Path) -> None:
    r = client.get("/bianca/sigma-pack.zip", headers=users.headers("observer"))
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    assert "jackal-detections/README.md" in zipfile.ZipFile(io.BytesIO(r.content)).namelist()
    assert client.get("/bianca/sigma-pack.zip").status_code == 401

    spec = importlib.util.spec_from_file_location(
        "export_sigma", ROOT / "scripts" / "export_sigma.py"
    )
    assert spec and spec.loader
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)
    assert cli.main([str(tmp_path / "pack"), "--date", "2026-12-17"]) == 0
    assert (tmp_path / "pack" / "tests" / "expected.json").exists()
    assert cli.main([str(tmp_path / "p.zip"), "--zip", "--date", "2026-12-17"]) == 0
    assert (tmp_path / "p.zip").read_bytes() == sigma_pack.to_zip(sigma_pack.build(DAY))
