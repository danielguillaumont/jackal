"""Field-level encryption at rest for sensitive dossier data (SECURITY_REVIEW: data-at-rest).

Collected OSINT about a target is the most sensitive data Jackal holds. On its own the SQLite
file is plaintext, so an exfiltrated database would hand an attacker every finding about every
target. `EncryptedString` is a SQLAlchemy type that transparently AES-256-GCM-encrypts a column's
value on the way to the database and decrypts it on the way back, so application code always sees
plaintext while the bytes at rest are ciphertext.

The data-encryption key is derived with HKDF-SHA256 from the commission signing key (domain-
separated by an `info` label) unless `JACKAL_DOSSIER_KEY` provides an explicit base64 32-byte key.
That means no new secret is required for the offline demo — the boot guard already forces a strong
signing key in production — while a deployment can still supply a dedicated, independently rotated
key. A random 96-bit nonce per record means equal plaintexts never produce equal ciphertext.
"""

from __future__ import annotations

import base64
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import String, TypeDecorator
from sqlalchemy.engine.interfaces import Dialect

from app.core.config import get_settings

# Versioned prefix so the format can evolve and so decrypt can tell ciphertext from legacy
# plaintext (a pre-encryption row, or a value written before this feature shipped).
_PREFIX = "gcm1:"
_NONCE_LEN = 12
_HKDF_INFO = b"jackal/dossier-field/v1"


def _data_key() -> bytes:
    settings = get_settings()
    explicit = settings.dossier_key
    if explicit:
        key = base64.b64decode(explicit, validate=True)
        if len(key) != 32:
            raise ValueError("JACKAL_DOSSIER_KEY must be base64 of a 32-byte key")
        return key
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_HKDF_INFO)
    return hkdf.derive(settings.signing_key.encode("utf-8"))


def encrypt_field(plaintext: str) -> str:
    """Return a versioned, base64 token: prefix + b64(nonce || ciphertext_with_tag)."""
    nonce = os.urandom(_NONCE_LEN)
    ct = AESGCM(_data_key()).encrypt(nonce, plaintext.encode("utf-8"), None)
    return _PREFIX + base64.b64encode(nonce + ct).decode("ascii")


def decrypt_field(token: str) -> str:
    """Decrypt a token from `encrypt_field`. A value without the prefix is returned unchanged,
    so rows written before encryption (or by an external import) still read."""
    if not token.startswith(_PREFIX):
        return token
    blob = base64.b64decode(token[len(_PREFIX) :], validate=True)
    nonce, ct = blob[:_NONCE_LEN], blob[_NONCE_LEN:]
    return AESGCM(_data_key()).decrypt(nonce, ct, None).decode("utf-8")


class EncryptedString(TypeDecorator):
    """A String column whose value is encrypted at rest and decrypted on load."""

    impl = String
    cache_ok = True

    def process_bind_param(self, value: str | None, dialect: Dialect) -> str | None:
        return None if value is None else encrypt_field(value)

    def process_result_value(self, value: str | None, dialect: Dialect) -> str | None:
        return None if value is None else decrypt_field(value)
