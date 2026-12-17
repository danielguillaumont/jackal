"""Dossier values are encrypted at rest (SECURITY_REVIEW: data-at-rest).

The application layer always sees plaintext, but the raw database column must be ciphertext so an
exfiltrated database file does not reveal collected OSINT.
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlmodel import Session

from app.core import crypto
from app.core.clock import utcnow
from app.models.dossier import DossierItem
from app.models.engagement import Engagement, Target


def test_crypto_round_trip() -> None:
    secret = "alice@greyholdings.example / +44 7700 900123"
    token = crypto.encrypt_field(secret)
    assert token.startswith("gcm1:")
    assert secret not in token
    assert crypto.decrypt_field(token) == secret


def test_nonce_is_random_per_write() -> None:
    assert crypto.encrypt_field("x") != crypto.encrypt_field("x")


def test_legacy_plaintext_reads_through() -> None:
    # A value written before encryption (no prefix) must still read.
    assert crypto.decrypt_field("plain-legacy-value") == "plain-legacy-value"


def test_value_is_ciphertext_at_rest_but_plaintext_via_orm(session: Session) -> None:
    secret = "sensitive-finding-42"
    engagement = Engagement(name="E", client_name="C")
    session.add(engagement)
    session.flush()
    assert engagement.id is not None
    target = Target(engagement_id=engagement.id, name="Avery Stone")
    session.add(target)
    session.flush()
    assert target.id is not None
    session.add(
        DossierItem(
            target_id=target.id,
            source="mock",
            data_type="email",
            value=secret,
            confidence=0.9,
            citation="fixture://x",
            expires_at=utcnow(),
        )
    )
    session.commit()

    # Raw SQL bypasses the ORM type: the stored bytes must not be the plaintext.
    raw = session.exec(sa.text("SELECT value FROM dossieritem")).first()[0]  # type: ignore[index]
    assert raw != secret
    assert raw.startswith("gcm1:")

    # Through the ORM the application sees plaintext again.
    session.expire_all()
    loaded = session.exec(sa.select(DossierItem)).first()[0]  # type: ignore[index]
    assert loaded.value == secret
