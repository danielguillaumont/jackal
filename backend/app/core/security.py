"""Operator password hashing (Argon2id) and JWT issuance/validation.

This protects Jackal's *own* operator accounts. It is unrelated to the simulation engine, which
never receives or stores any secret (CLAUDE.md §2.1).

- Hashing uses Argon2id (argon2-cffi, OWASP-recommended parameters by default).
- Hashes from the earlier PBKDF2 scheme still verify, and are upgraded to Argon2id on the next
  successful login (`needs_rehash`).
- Plaintext passwords are never logged, never written to the audit chain, and never persisted.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.core.config import get_settings

ARGON2_PREFIX = "$argon2id$"
_LEGACY_PREFIX = "pbkdf2_sha256$"

# Module-level so tests can swap in cheaper parameters; production uses library defaults.
_hasher = PasswordHasher()


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def _verify_legacy_pbkdf2(password: str, hashed: str) -> bool:
    try:
        _scheme, iterations, salt_b64, digest_b64 = hashed.split("$")
    except ValueError:
        return False
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), base64.b64decode(salt_b64), int(iterations)
    )
    return hmac.compare_digest(digest, base64.b64decode(digest_b64))


def verify_password(password: str, hashed: str) -> bool:
    if hashed.startswith(ARGON2_PREFIX):
        try:
            return _hasher.verify(hashed, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False
    if hashed.startswith(_LEGACY_PREFIX):
        return _verify_legacy_pbkdf2(password, hashed)
    return False


def needs_rehash(hashed: str) -> bool:
    """True for legacy hashes or Argon2id hashes made with outdated parameters."""
    if not hashed.startswith(ARGON2_PREFIX):
        return True
    return _hasher.check_needs_rehash(hashed)


def create_access_token(
    user_id: int, role: str, token_version: int = 0, auth_time: int | None = None
) -> str:
    """Mint a session token.

    `auth_time` is when the person last actually proved who they are, which is what step-up
    checks. A password sign-in proves it now (the default). An SSO sign-in passes the IdP's
    `auth_time`, which may be long ago: a silent IdP session refresh is not a re-authentication,
    so it must not satisfy step-up. 0 means "unknown", which step-up treats as too old.
    """
    settings = get_settings()
    now = datetime.now(UTC)
    claims: dict[str, Any] = {
        "sub": str(user_id),
        "role": role,
        "ver": token_version,  # must match the user's current token_version (revocation)
        "jti": uuid.uuid4().hex,  # unique token id, for future denylisting / correlation
        "iat": now,
        "exp": now + timedelta(minutes=settings.jwt_ttl_minutes),
        "auth_time": int(now.timestamp()) if auth_time is None else auth_time,
    }
    return jwt.encode(claims, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
