"""The Seal: Ed25519 audit receipts and commission seals, verifiable offline."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.core import seal
from app.models.audit import AuditEvent
from tests.conftest import Clock, Users, World, build_world

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "verify_receipt.py"


@pytest.fixture(scope="module")
def verifier() -> ModuleType:
    spec = importlib.util.spec_from_file_location("verify_receipt", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _receipt(client: TestClient, users: Users, eid: int, who: str = "observer") -> dict[str, Any]:
    r = client.get(f"/engagements/{eid}/audit/receipt", headers=users.headers(who))
    assert r.status_code == 200, r.text
    return dict(r.json())


def _all_pass(verifier: ModuleType, doc: dict[str, Any], key: str | None = None) -> bool:
    return all(ok for ok, _ in verifier.verify(doc, key))


def test_receipt_verifies_offline_with_pinned_key(
    client: TestClient, users: Users, world: World, verifier: ModuleType, tmp_path: Path
) -> None:
    pinned = client.get("/seal/public-key", headers=users.headers("observer")).json()
    assert pinned["algorithm"] == "Ed25519" and pinned["dev_key"] is True

    receipt = _receipt(client, users, world.engagement_id)
    assert receipt["kind"] == "jackal.audit-receipt/v1"
    assert receipt["chain"]["valid"] is True and receipt["chain"]["events"] >= 3
    assert receipt["seal"]["key_id"] == pinned["key_id"]
    assert "payload_json" not in receipt["events"][0], "payloads stay inside Jackal"
    assert _all_pass(verifier, receipt, pinned["public_key"])
    assert seal.verify(receipt, pinned["public_key"])

    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(receipt))
    assert verifier.main([str(path), "--public-key", pinned["public_key"]]) == 0


def test_tampering_is_caught(
    client: TestClient, users: Users, world: World, verifier: ModuleType
) -> None:
    receipt = _receipt(client, users, world.engagement_id)

    edited = copy.deepcopy(receipt)
    edited["events"][1]["action"] = "commission.nothing_to_see"
    results = verifier.verify(edited)
    assert results[0][0] is False and results[1][0] is False

    dropped = copy.deepcopy(receipt)
    del dropped["events"][1]
    assert not _all_pass(verifier, dropped)

    other_key = "A" * 43 + "="
    assert not _all_pass(verifier, receipt, other_key), "a different pinned key must fail"
    assert not seal.verify(edited)


def test_receipt_issuance_is_audited_and_chained(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    first = _receipt(client, users, world.engagement_id)
    second = _receipt(client, users, world.engagement_id)
    assert second["chain"]["events"] == first["chain"]["events"] + 1
    assert second["events"][-1]["action"] == "audit.receipt_issued"
    assert second["events"][-1]["prev_hash"] == first["chain"]["head_hash"]
    issued = session.exec(
        select(AuditEvent).where(AuditEvent.action == "audit.receipt_issued")
    ).all()
    assert len(issued) == 2


def test_commission_seal(
    client: TestClient, users: Users, clock: Clock, world: World, verifier: ModuleType
) -> None:
    r = client.get(f"/commissions/{world.commission_id}/seal", headers=users.headers("observer"))
    assert r.status_code == 200, r.text
    doc = r.json()
    assert doc["kind"] == "jackal.commission-seal/v1" and doc["status"] == "active"
    assert doc["commission"]["allowlist"] == [world.in_scope_id]
    assert _all_pass(verifier, doc)

    doc["commission"]["allowlist"].append(world.out_of_scope_id)
    assert not _all_pass(verifier, doc), "widening the scope breaks the seal"

    draft = build_world(client, users, clock, sign=False)
    r = client.get(f"/commissions/{draft.commission_id}/seal", headers=users.headers("lead"))
    assert r.status_code == 409 and r.json()["detail"] == "commission_not_signed"
    assert client.get("/commissions/999/seal", headers=users.headers("lead")).status_code == 404


def test_seal_routes_need_a_user(client: TestClient, world: World) -> None:
    assert client.get("/seal/public-key").status_code == 401
    assert client.get(f"/engagements/{world.engagement_id}/audit/receipt").status_code == 401


def test_bad_seal_key_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("JACKAL_SEAL_KEY", "bm90LTMyLWJ5dGVz")  # "not-32-bytes"
    with pytest.raises(seal.SealKeyError):
        seal.public_key_info()
