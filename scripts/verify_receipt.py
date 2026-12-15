#!/usr/bin/env python3
"""Verify a Jackal audit receipt or commission seal offline.

    python scripts/verify_receipt.py receipt.json [--public-key BASE64]

Needs only Python 3.10+ and the `cryptography` package: no Jackal code, no server, no database.
Checks the Ed25519 seal, and for an audit receipt also recomputes every event hash from the
genesis constant and checks the links between them. Pass --public-key with the key you pinned
out of band; without it the key embedded in the document is used, which proves integrity but
not origin. Exit code 0 means every check passed.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import zipfile
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)


def check_seal(doc: dict[str, Any], trusted_key: str | None) -> tuple[bool, str]:
    block = doc.get("seal")
    if not isinstance(block, dict) or block.get("algorithm") != "Ed25519":
        return False, "no Ed25519 seal block"
    if trusted_key and trusted_key != block.get("public_key"):
        return False, "sealed with a different key than the one you trust"
    body = {k: v for k, v in doc.items() if k != "seal"}
    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(block["public_key"]))
        key.verify(base64.b64decode(block["signature"]), canonical_json(body).encode("utf-8"))
    except (InvalidSignature, KeyError, ValueError):
        return False, "signature does not verify"
    origin = "pinned key" if trusted_key else "embedded key (integrity only)"
    dev = " — DEVELOPMENT KEY" if block.get("dev_key") else ""
    return True, f"seal valid, key {block.get('key_id')} via {origin}{dev}"


def check_chain(doc: dict[str, Any]) -> tuple[bool, str]:
    chain = doc["chain"]
    prev = chain["genesis"]
    for i, ev in enumerate(doc["events"], start=1):
        if ev["prev_hash"] != prev:
            return False, f"event #{ev['id']} (position {i}) does not link to the one before it"
        joined = "|".join(
            [
                ev["prev_hash"],
                ev["actor"],
                ev["module"],
                ev["action"],
                ev["payload_hash"],
                ev["created_at"],
            ]
        )
        if hashlib.sha256(joined.encode("utf-8")).hexdigest() != ev["hash"]:
            return False, f"event #{ev['id']} (position {i}) hash does not recompute"
        prev = ev["hash"]
    if len(doc["events"]) != chain["events"] or prev != chain["head_hash"]:
        return False, "event count or head hash does not match the chain summary"
    return True, f"chain recomputed: {chain['events']} events, head {prev[:16]}…"


def verify(doc: dict[str, Any], trusted_key: str | None = None) -> list[tuple[bool, str]]:
    results = [check_seal(doc, trusted_key)]
    if doc.get("kind") == "jackal.audit-receipt/v1":
        results.append(check_chain(doc))
    return results


def verify_bundle(path: str, trusted_key: str | None) -> list[tuple[bool, str]]:
    """Verify a Jackal evidence bundle (.zip): the manifest seal, every file's SHA-256, the audit
    chain, and each commission seal — all offline, against the pinned key."""
    results: list[tuple[bool, str]] = []
    with zipfile.ZipFile(path) as zf:
        names = set(zf.namelist())
        if "manifest.json" not in names:
            return [(False, "not a Jackal evidence bundle: manifest.json missing")]
        manifest = json.loads(zf.read("manifest.json"))
        ok, msg = check_seal(manifest, trusted_key)
        results.append((ok, f"manifest {msg}"))
        key = manifest.get("seal", {}).get("public_key")
        for entry in manifest.get("files", []):
            name = entry["name"]
            if name not in names:
                results.append((False, f"{name}: listed in manifest but missing from the zip"))
                continue
            actual = hashlib.sha256(zf.read(name)).hexdigest()
            results.append(
                (actual == entry["sha256"], f"{name}: SHA-256 {'matches' if actual == entry['sha256'] else 'DOES NOT MATCH'}")
            )
        if "audit_receipt.json" in names:
            receipt = json.loads(zf.read("audit_receipt.json"))
            results.append(check_seal(receipt, trusted_key or key))
            results.append(check_chain(receipt))
        for sealed in json.loads(zf.read("commission_seals.json")) if "commission_seals.json" in names else []:
            ok, msg = check_seal(sealed, trusted_key or key)
            results.append((ok, f"commission seal: {msg}"))
    return results


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("file")
    ap.add_argument("--public-key", help="base64 Ed25519 public key you trust")
    args = ap.parse_args(argv)
    if args.file.endswith(".zip") or zipfile.is_zipfile(args.file):
        results = verify_bundle(args.file, args.public_key)
        print("jackal.evidence-bundle/v1")
    else:
        with open(args.file, encoding="utf-8") as fh:
            doc = json.load(fh)
        results = verify(doc, args.public_key)
        print(f"{doc.get('kind', 'unknown document')}")
    for ok, msg in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {msg}")
    return 0 if all(ok for ok, _ in results) else 1


if __name__ == "__main__":
    sys.exit(main())
