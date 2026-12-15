"""The Seal: Ed25519 signatures a client can check offline, with only Jackal's public key.

The commission HMAC proves integrity to whoever holds the server's secret. A seal goes further:
anyone with the public key can verify a sealed document (an audit receipt, a signed commission)
without trusting or even reaching the Jackal server.

The key is a 32-byte Ed25519 seed from JACKAL_SEAL_KEY (base64). Without it, a development key
is derived from the commission signing key and every seal says `dev_key: true`, so a demo seal
is never mistaken for a production one.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from functools import lru_cache
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.core.config import get_settings
from app.core.hashing import canonical_json

ALGORITHM = "Ed25519"


class SealKeyError(RuntimeError):
    """JACKAL_SEAL_KEY is set but is not a base64 32-byte seed."""


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


@lru_cache(maxsize=4)
def _load(seal_key: str, signing_key: str) -> tuple[Ed25519PrivateKey, bool]:
    if seal_key:
        try:
            seed = base64.b64decode(seal_key, validate=True)
        except binascii.Error as exc:
            raise SealKeyError("JACKAL_SEAL_KEY is not valid base64") from exc
        if len(seed) != 32:
            raise SealKeyError("JACKAL_SEAL_KEY must decode to 32 bytes")
        return Ed25519PrivateKey.from_private_bytes(seed), False
    seed = hashlib.sha256(f"jackal-dev-seal|{signing_key}".encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed), True


def _key() -> tuple[Ed25519PrivateKey, bool]:
    s = get_settings()
    return _load(s.seal_key, s.signing_key)


def public_key_raw() -> bytes:
    return _key()[0].public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def key_id(raw_public: bytes | None = None) -> str:
    return hashlib.sha256(raw_public or public_key_raw()).hexdigest()[:16]


def public_key_info() -> dict[str, Any]:
    raw = public_key_raw()
    return {
        "algorithm": ALGORITHM,
        "key_id": key_id(raw),
        "public_key": _b64(raw),
        "dev_key": _key()[1],
    }


def seal(document: dict[str, Any]) -> dict[str, Any]:
    """Return the document with a `seal` block signing its canonical JSON (minus the seal)."""
    body = {k: v for k, v in document.items() if k != "seal"}
    signature = _key()[0].sign(canonical_json(body).encode("utf-8"))
    return {**body, "seal": {**public_key_info(), "signature": _b64(signature)}}


def verify(document: dict[str, Any], trusted_public_key: str | None = None) -> bool:
    """Check a sealed document against a trusted public key, else the embedded one."""
    block = document.get("seal")
    if not isinstance(block, dict) or block.get("algorithm") != ALGORITHM:
        return False
    body = {k: v for k, v in document.items() if k != "seal"}
    try:
        raw = base64.b64decode(trusted_public_key or block["public_key"], validate=True)
        Ed25519PublicKey.from_public_bytes(raw).verify(
            base64.b64decode(block["signature"], validate=True),
            canonical_json(body).encode("utf-8"),
        )
    except (InvalidSignature, KeyError, ValueError, binascii.Error):
        return False
    return True
