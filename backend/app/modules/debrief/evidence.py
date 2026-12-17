"""The Dossier of Record — a one-click, offline-verifiable evidence bundle (ROADMAP 2.1 §13).

Regulated clients do not want five separate API calls to prove what was authorized and what Jackal
recorded. This assembles the whole chain of custody into one signed ZIP:

- ``commission_seals.json`` — every signed commission under the Ed25519 seal (what was authorized).
- ``audit_receipt.json``    — the full hash-chained audit log with its seal (what happened).
- ``checkpoints.json``      — the sealed anti-rewrite checkpoints (proof the chain was not rebuilt).
- ``verify_report.json``    — chain + checkpoint verification computed at export time.
- ``manifest.json``         — a sealed manifest that signs the SHA-256 of every other file, so the
                              whole bundle is tamper-evident under one signature.
- ``README.txt``            — how to verify it offline with ``scripts/verify_receipt.py``.

The export is itself recorded as one ``evidence.bundle_exported`` audit event *before* the receipt
is built, so the receipt inside the bundle contains the very event that says it was exported.
"""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from typing import Any

from sqlmodel import Session

from app.core import audit, seal
from app.core.clock import utcnow
from app.models.user import User
from app.modules.commission import receipts, service

BUNDLE_KIND = "jackal.evidence-bundle/v1"

README = """\
Jackal — Evidence Bundle (offline-verifiable)
=============================================

This bundle is a point-in-time, cryptographically sealed record of one engagement.

Files
-----
  commission_seals.json  Every signed commission, each under Jackal's Ed25519 seal.
  audit_receipt.json     The full hash-chained audit log, sealed.
  checkpoints.json       The sealed anti-rewrite checkpoints anchoring the chain.
  verify_report.json     Chain + checkpoint verification as computed at export time.
  manifest.json          Sealed manifest: signs the SHA-256 of every file above.

How to verify, with no server and no network
---------------------------------------------
  1. Pin Jackal's public key out of band (manifest.json -> seal.public_key; confirm the
     key_id with the red team through a separate channel).
  2. Recompute the SHA-256 of each file and compare to manifest.files[].sha256.
  3. Check the Ed25519 signature on manifest.json, audit_receipt.json and each commission
     seal against the pinned key:
         python scripts/verify_receipt.py audit_receipt.json --public-key <key>
  4. Recompute the audit hash chain from audit_receipt.json ("chain.hash_formula") and
     confirm the head hash and that every checkpoint's tip_hash matches.

A single changed byte in any file breaks either that file's SHA-256 in the manifest or the
manifest's own signature. Nothing here contains a captured credential or any target payload —
only hashes, authorizations, and engagement events.
"""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _dump(obj: Any) -> bytes:
    return json.dumps(obj, indent=2, sort_keys=True, default=str).encode("utf-8")


def build_bundle(session: Session, actor: User, engagement_id: int) -> tuple[bytes, dict[str, Any]]:
    """Return ``(zip_bytes, summary)``. Records one export event, then snapshots the engagement."""
    eng = service.get_engagement(session, engagement_id)

    # Record the export first, so the receipt below includes this very event.
    audit.record(
        session,
        engagement_id=engagement_id,
        actor_id=actor.id,
        module="debrief",
        action="evidence.bundle_exported",
        payload={"engagement_id": engagement_id, "key_id": seal.public_key_info()["key_id"]},
        commit=True,
    )

    commissions = service.list_commissions(session, engagement_id)
    commission_seals = [
        receipts.build_commission_seal_document(c)
        for c in commissions
        if c.signature_hash is not None
    ]
    receipt = receipts.build_receipt_document(session, engagement_id, actor.id)
    checkpoints = [cp.sealed_json for cp in audit.list_checkpoints(session, engagement_id)]
    chain = audit.verify_chain(session, engagement_id)
    cp_report = audit.verify_checkpoints(session, engagement_id)
    verify_report = {
        "verified_at": utcnow().isoformat(),
        "chain": {
            "valid": chain.valid,
            "events_checked": chain.events_checked,
            "first_break_id": chain.first_break_id,
            "reason": chain.reason,
        },
        "checkpoints": {
            "valid": cp_report.valid,
            "chain_valid": cp_report.chain_valid,
            "checkpoints_checked": cp_report.checkpoints_checked,
            "first_bad_checkpoint_id": cp_report.first_bad_checkpoint_id,
            "reason": cp_report.reason,
        },
    }

    # The content files, each as deterministic JSON bytes.
    files: dict[str, bytes] = {
        "commission_seals.json": _dump(commission_seals),
        "audit_receipt.json": _dump(receipt),
        "checkpoints.json": _dump(checkpoints),
        "verify_report.json": _dump(verify_report),
        "README.txt": README.encode("utf-8"),
    }
    from app.modules.commission import disposal

    cert = disposal.certificate(session, engagement_id)
    if cert is not None:
        files["disposal_certificate.json"] = _dump(cert)

    # The manifest seals the SHA-256 of every other file: one signature covers the whole bundle.
    manifest = seal.seal(
        {
            "kind": BUNDLE_KIND,
            "issued_at": utcnow().isoformat(),
            "issued_by": actor.id,
            "engagement": {"id": eng.id, "name": eng.name, "client_name": eng.client_name},
            "chain_valid": chain.valid,
            "checkpoints_valid": cp_report.valid,
            "commissions_sealed": len(commission_seals),
            "events": receipt["chain"]["events"],
            "files": [
                {"name": name, "sha256": _sha256(data)} for name, data in sorted(files.items())
            ],
        }
    )
    files["manifest.json"] = _dump(manifest)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(files):
            zf.writestr(name, files[name])
    data = buf.getvalue()

    summary = {
        "engagement_id": engagement_id,
        "sha256": _sha256(data),
        "bytes": len(data),
        "commissions_sealed": len(commission_seals),
        "events": receipt["chain"]["events"],
        "chain_valid": chain.valid,
        "checkpoints_valid": cp_report.valid,
        "key_id": manifest["seal"]["key_id"],
    }
    return data, summary


def filename(engagement_id: int) -> str:
    stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
    return f"jackal-evidence-eng{engagement_id}-{stamp}.zip"
