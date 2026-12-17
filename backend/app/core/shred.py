"""Crypto-shredding for personal data inside append-only records.

The audit chain cannot be edited (safety invariant §2.5), yet a target's name or a recipient
reference recorded in it is personal data that has to be destroyable at close-out. So those
values are written to the chain encrypted under a per-engagement key, and the chain hashes the
ciphertext. Destroying the key destroys the data; every hash, and so the chain, stays valid.

Tokens look like `shred1:<engagement id>:<base64(nonce || ciphertext)>`. The engagement id is
bound as AES-GCM associated data, so a token can't be replayed into another engagement.
"""

from __future__ import annotations

import base64
import os
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlmodel import Session, select

from app.core.clock import utcnow
from app.core.config import get_settings
from app.models.disposal import EngagementKey

PREFIX = "shred1:"
DESTROYED = "[destroyed at disposal]"
_NONCE = 12
_WRAP_INFO = b"jackal/engagement-key-wrap/v1"


def _wrapping_key() -> bytes:
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_WRAP_INFO)
    return hkdf.derive(get_settings().signing_key.encode("utf-8"))


def _row(session: Session, engagement_id: int) -> EngagementKey | None:
    return session.exec(
        select(EngagementKey).where(EngagementKey.engagement_id == engagement_id)
    ).first()


def _ad(engagement_id: int) -> bytes:
    return f"jackal-engagement:{engagement_id}".encode()


def engagement_key(session: Session, engagement_id: int, *, create: bool = False) -> bytes | None:
    """The engagement's data key, or None once it was destroyed (or never made)."""
    row = _row(session, engagement_id)
    if row is None:
        if not create:
            return None
        raw = os.urandom(32)
        nonce = os.urandom(_NONCE)
        wrapped = AESGCM(_wrapping_key()).encrypt(nonce, raw, _ad(engagement_id))
        session.add(
            EngagementKey(
                engagement_id=engagement_id,
                wrapped_key=base64.b64encode(nonce + wrapped).decode("ascii"),
            )
        )
        session.flush()
        return raw
    if row.wrapped_key is None:
        if create:
            raise KeyDestroyed(engagement_id)
        return None
    blob = base64.b64decode(row.wrapped_key)
    return AESGCM(_wrapping_key()).decrypt(blob[:_NONCE], blob[_NONCE:], _ad(engagement_id))


class KeyDestroyed(RuntimeError):
    """The engagement was disposed of; nothing new can be written under its key."""

    def __init__(self, engagement_id: int) -> None:
        super().__init__(f"engagement {engagement_id} data key was destroyed at disposal")
        self.engagement_id = engagement_id


def protect(session: Session, engagement_id: int, plaintext: str) -> str:
    key = engagement_key(session, engagement_id, create=True)
    assert key is not None
    nonce = os.urandom(_NONCE)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), _ad(engagement_id))
    return f"{PREFIX}{engagement_id}:{base64.b64encode(nonce + ct).decode('ascii')}"


def is_token(value: object) -> bool:
    return isinstance(value, str) and value.startswith(PREFIX)


def reveal_value(
    session: Session, token: str, _cache: dict[int, bytes | None] | None = None
) -> str:
    """Plaintext for a token, or DESTROYED once its engagement key is gone."""
    try:
        eid_raw, b64 = token[len(PREFIX) :].split(":", 1)
        eid = int(eid_raw)
        blob = base64.b64decode(b64, validate=True)
    except ValueError:
        return DESTROYED
    cache = _cache if _cache is not None else {}
    if eid not in cache:
        cache[eid] = engagement_key(session, eid)
    key = cache[eid]
    if key is None:
        return DESTROYED
    try:
        return AESGCM(key).decrypt(blob[:_NONCE], blob[_NONCE:], _ad(eid)).decode("utf-8")
    except InvalidTag:
        return DESTROYED


def reveal(session: Session, payload: Any, _cache: dict[int, bytes | None] | None = None) -> Any:
    """Walk a JSON payload and decrypt every token in it, for display only."""
    cache = _cache if _cache is not None else {}
    if is_token(payload):
        return reveal_value(session, payload, cache)
    if isinstance(payload, dict):
        return {k: reveal(session, v, cache) for k, v in payload.items()}
    if isinstance(payload, list):
        return [reveal(session, v, cache) for v in payload]
    return payload


def destroy(session: Session, engagement_id: int) -> bool:
    """Delete the wrapped key. Returns True if a key existed."""
    row = _row(session, engagement_id)
    if row is None:
        session.add(
            EngagementKey(engagement_id=engagement_id, wrapped_key=None, destroyed_at=utcnow())
        )
        return False
    existed = row.wrapped_key is not None
    row.wrapped_key = None
    row.destroyed_at = row.destroyed_at or utcnow()
    session.add(row)
    return existed
