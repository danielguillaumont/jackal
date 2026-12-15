"""Commission signatures: an HMAC over the commission's authorizing content.

If any authorizing field (scope, RoE, allowlist, channels, window, signer) changes after signing,
the signature no longer verifies and the gate treats the commission as not active.
"""

from __future__ import annotations

from typing import Any

from app.core.hashing import hmac_sign, hmac_verify
from app.models.engagement import Commission


def signing_payload(c: Commission) -> dict[str, Any]:
    return {
        "commission_id": c.id,
        "engagement_id": c.engagement_id,
        "scope": c.scope_json,
        "roe": c.roe_text,
        "drafted_by": c.drafted_by,
        "allowlist": sorted(c.allowlist_json),
        "channels": sorted(c.channels_json),
        "valid_from": c.valid_from.isoformat(),
        "valid_to": c.valid_to.isoformat(),
        "signed_by": c.signed_by,
        "signed_at": c.signed_at.isoformat() if c.signed_at else None,
    }


def sign(c: Commission, key: str) -> str:
    return hmac_sign(key, signing_payload(c))


def signature_valid(c: Commission, key: str) -> bool:
    return c.signature_hash is not None and hmac_verify(key, signing_payload(c), c.signature_hash)
