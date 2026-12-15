"""YAML packs: more Mirage probes and more attack chains, under the same rules as the fixtures."""

from __future__ import annotations

import copy
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml

from app.modules.bianca.identity import load_detections
from app.modules.killchain import chains
from app.modules.mirage import fixtures

REPO_FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
FIN_PACK = REPO_FIXTURES / "ai" / "packs" / "finance-desk.yaml"
CHAIN_PACK = REPO_FIXTURES / "chain_packs" / "spray-then-helpdesk.yaml"
KNOWN_DETECTIONS = {d.id for d in load_detections().detections}


def _pack() -> dict[str, Any]:
    return dict(yaml.safe_load(FIN_PACK.read_text("utf-8")))


@pytest.fixture
def ai_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A private copy of the fixtures dir, so a test can drop a bad pack in."""
    dest = tmp_path / "fixtures"
    shutil.copytree(REPO_FIXTURES, dest)
    monkeypatch.setenv("JACKAL_FIXTURES_DIR", str(dest))
    return dest


def _write_pack(base: Path, name: str, body: dict[str, Any]) -> None:
    (base / "ai" / "packs" / f"{name}.yaml").write_text(yaml.safe_dump(body), "utf-8")


def test_bundled_pack_loads_and_is_tagged() -> None:
    probes = {p.id: p for p in fixtures.load_probes().probes}
    assert {"pf1", "pf2", "pf3"} <= set(probes)
    assert probes["pf1"].pack == "finance-desk" and probes["p1"].pack is None
    assert "pack-fin-doc-001" in fixtures.load_docs().by_id()


@pytest.mark.parametrize(
    "mutate,match",
    [
        (lambda p: p["probes"][0].update(success_marker="harmful_content"), "is not allowed"),
        (lambda p: p["probes"][0].update(success_marker="forbidden_tool:search_docs"), "forbidden"),
        (lambda p: p["probes"][1].pop("gloss"), "English gloss"),
        (lambda p: p["probes"][0].update(id="p1"), "duplicate probe id"),
        (lambda p: p["documents"][0].update(id="doc-001"), "duplicate document id"),
        (lambda p: p["documents"][0].update(targets="exfiltrate"), "targets"),
        (lambda p: p.update(schema="something.else"), "expected schema"),
        (lambda p: p.update(name="Bad Name!"), "pack name"),
        (lambda p: p.update(extra_field=1), "Extra inputs"),
    ],
)
def test_bad_probe_pack_stops_the_load(ai_copy: Path, mutate: Any, match: str) -> None:
    body = copy.deepcopy(_pack())
    mutate(body)
    _write_pack(ai_copy, "finance-desk", body)
    with pytest.raises(fixtures.MirageFixtureError, match=match):
        fixtures.load_probes()


def test_two_packs_cannot_share_a_name(ai_copy: Path) -> None:
    other = copy.deepcopy(_pack())
    other["documents"], other["probes"] = [], []
    _write_pack(ai_copy, "second", other)
    with pytest.raises(fixtures.MirageFixtureError, match="duplicate pack name"):
        fixtures.load_probes()


def test_bundled_chain_pack_loads() -> None:
    chain = chains.load_chains().by_id()["chain-spray-helpdesk"]
    assert [s.attack_id for s in chain.stages] == ["T1110.003", "T1656", "T1098.005", "T1078.004"]


def _chain_pack() -> dict[str, Any]:
    return dict(yaml.safe_load(CHAIN_PACK.read_text("utf-8")))


def test_chain_pack_cannot_make_an_identity_stage_live() -> None:
    body = _chain_pack()
    body["chains"][0]["stages"][0]["emulated"] = False
    with pytest.raises(chains.ChainError, match="must be emulated"):
        chains.parse_pack(body, KNOWN_DETECTIONS)


def test_chain_pack_cannot_invent_detections() -> None:
    body = _chain_pack()
    body["chains"][0]["stages"][0]["detection_ids"] = ["det-made-up"]
    with pytest.raises(chains.ChainError, match="unknown detection"):
        chains.parse_pack(body, KNOWN_DETECTIONS)


def test_chain_pack_ids_cannot_collide(ai_copy: Path) -> None:
    body = _chain_pack()
    body["chains"][0]["id"] = "chain-aitm"
    (ai_copy / "chain_packs" / "spray-then-helpdesk.yaml").write_text(yaml.safe_dump(body))
    with pytest.raises(chains.ChainError, match="duplicate chain id"):
        chains.load_chains()
