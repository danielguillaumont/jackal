"""Canonical hashing primitives used by the audit chain and commission signatures."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

GENESIS_HASH = "0" * 64


def canonical_json(data: Any) -> str:
    """Deterministic JSON: sorted keys, no whitespace, ISO datetimes."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def payload_hash(payload: dict[str, Any]) -> str:
    return sha256_hex(canonical_json(payload))


def chain_hash(
    prev_hash: str, actor: str, module: str, action: str, p_hash: str, created_at: str
) -> str:
    """hash = sha256(prev_hash + actor + module + action + payload_hash + created_at).

    Fields are joined with '|' so that adjacent fields cannot be shifted into one another.
    """
    return sha256_hex("|".join([prev_hash, actor, module, action, p_hash, created_at]))


def hmac_sign(key: str, data: dict[str, Any]) -> str:
    return hmac.new(key.encode("utf-8"), canonical_json(data).encode("utf-8"), "sha256").hexdigest()


def hmac_verify(key: str, data: dict[str, Any], signature: str) -> bool:
    return hmac.compare_digest(hmac_sign(key, data), signature)
