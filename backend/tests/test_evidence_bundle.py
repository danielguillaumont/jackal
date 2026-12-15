"""The evidence bundle: one sealed, offline-verifiable ZIP of an engagement's chain of custody."""

from __future__ import annotations

import io
import json
import zipfile

from fastapi.testclient import TestClient

from app.core import seal
from tests.conftest import Users, World


def _bundle(client: TestClient, users: Users, world: World, who: str = "lead") -> zipfile.ZipFile:
    r = client.post(
        f"/engagements/{world.engagement_id}/evidence-bundle", headers=users.headers(who)
    )
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "application/zip"
    assert r.headers["X-Bundle-SHA256"]
    return zipfile.ZipFile(io.BytesIO(r.content))


def test_bundle_contains_every_artifact(client: TestClient, users: Users, world: World) -> None:
    zf = _bundle(client, users, world)
    names = set(zf.namelist())
    assert names == {
        "manifest.json",
        "commission_seals.json",
        "audit_receipt.json",
        "checkpoints.json",
        "verify_report.json",
        "README.txt",
    }


def test_manifest_seals_every_file_hash(client: TestClient, users: Users, world: World) -> None:
    import hashlib

    zf = _bundle(client, users, world)
    manifest = json.loads(zf.read("manifest.json"))
    # The manifest's own Ed25519 signature must verify against the server key.
    assert seal.verify(manifest)
    # Every listed file hash must match the bytes in the zip.
    for entry in manifest["files"]:
        actual = hashlib.sha256(zf.read(entry["name"])).hexdigest()
        assert actual == entry["sha256"], entry["name"]
    assert manifest["chain_valid"] is True
    assert manifest["checkpoints_valid"] is True


def test_tampering_breaks_the_manifest(client: TestClient, users: Users, world: World) -> None:
    zf = _bundle(client, users, world)
    manifest = json.loads(zf.read("manifest.json"))
    receipt_hash = next(f["sha256"] for f in manifest["files"] if f["name"] == "audit_receipt.json")
    # Flip a byte in the receipt → its recomputed hash no longer matches the sealed manifest.
    import hashlib

    tampered = zf.read("audit_receipt.json") + b" "
    assert hashlib.sha256(tampered).hexdigest() != receipt_hash


def test_receipt_includes_the_export_event(client: TestClient, users: Users, world: World) -> None:
    zf = _bundle(client, users, world)
    receipt = json.loads(zf.read("audit_receipt.json"))
    actions = [e["action"] for e in receipt["events"]]
    assert "evidence.bundle_exported" in actions
    assert seal.verify(receipt)


def test_observer_can_export(client: TestClient, users: Users, world: World) -> None:
    # The bundle is the regulator-facing artifact, so a client observer may export it.
    _bundle(client, users, world, who="observer")


def test_non_member_cannot_export(client: TestClient, users: Users, world: World) -> None:
    other = client.post(
        "/engagements", json={"name": "Other", "client_name": "Z"}, headers=users.headers("lead")
    ).json()
    # The operator is not a member of this fresh engagement.
    r = client.post(
        f"/engagements/{other['id']}/evidence-bundle", headers=users.headers("operator")
    )
    assert r.status_code == 403


def test_bundle_verifies_with_the_shipped_offline_tool(
    client: TestClient, users: Users, world: World, tmp_path
) -> None:  # type: ignore[no-untyped-def]
    """The flagship promise: a client verifies the whole bundle offline with the shipped tool."""
    import importlib.util
    from pathlib import Path

    r = client.post(
        f"/engagements/{world.engagement_id}/evidence-bundle", headers=users.headers("lead")
    )
    assert r.status_code == 200
    zip_path = tmp_path / "bundle.zip"
    zip_path.write_bytes(r.content)

    script = Path(__file__).resolve().parents[2] / "scripts" / "verify_receipt.py"
    spec = importlib.util.spec_from_file_location("jackal_verify", script)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    results = mod.verify_bundle(str(zip_path), None)
    assert results, "verifier returned no checks"
    assert all(ok for ok, _ in results), [m for ok, m in results if not ok]
    # main() returns 0 on a clean bundle.
    assert mod.main([str(zip_path)]) == 0


def test_offline_tool_flags_a_tampered_bundle(
    client: TestClient, users: Users, world: World, tmp_path
) -> None:  # type: ignore[no-untyped-def]
    import importlib.util
    import zipfile
    from pathlib import Path

    r = client.post(
        f"/engagements/{world.engagement_id}/evidence-bundle", headers=users.headers("lead")
    )
    src = zipfile.ZipFile(io.BytesIO(r.content))
    # Rebuild the zip with one file's bytes altered; the manifest SHA-256 must now fail.
    tampered = tmp_path / "tampered.zip"
    with zipfile.ZipFile(tampered, "w") as out:
        for name in src.namelist():
            data = src.read(name)
            if name == "audit_receipt.json":
                data = data + b"\n"
            out.writestr(name, data)

    script = Path(__file__).resolve().parents[2] / "scripts" / "verify_receipt.py"
    spec = importlib.util.spec_from_file_location("jackal_verify2", script)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.main([str(tampered)]) == 1  # non-zero: verification failed
