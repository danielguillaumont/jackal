"""Fail-closed boot validation (SECURITY_REVIEW §1.1, THREAT_MODEL §4 Spoofing).

The JWT secret, the commission signing key, and the Ed25519 seal key are the master keys for
operator identity, authorization, and tamper-evidence respectively. They ship with *public*
dev-only defaults so the demo runs offline — which means a deployment that forgets to set them
would authenticate, authorize, and "seal" with values printed in this repository.

`enforce_boot()` runs in `create_app()`. In a dev environment it only collects advisories; in a
production/staging environment (`JACKAL_ENV`) it raises `InsecureBootError` and refuses to start
if any master key is missing, a known dev default, reused across roles, too short, or low-entropy.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass

from app.core.config import DEV_JWT_SECRET, DEV_SIGNING_KEY, Settings

MIN_SECRET_LEN = 32
MIN_UNIQUE_CHARS = 8


class InsecureBootError(RuntimeError):
    """Raised in a production environment when a master key is insecure. Boot is refused."""


@dataclass(frozen=True)
class BootFinding:
    level: str  # "error" (fail-closed in prod) | "warning" (advisory)
    code: str
    message: str


def _weak(secret: str) -> bool:
    return len(secret) < MIN_SECRET_LEN or len(set(secret)) < MIN_UNIQUE_CHARS


def check_settings(settings: Settings) -> list[BootFinding]:
    """Return findings for the current settings. Pure; no side effects."""
    findings: list[BootFinding] = []

    if settings.jwt_secret == DEV_JWT_SECRET:
        findings.append(
            BootFinding(
                "error", "jwt_secret_default", "JACKAL_JWT_SECRET is the public dev default"
            )
        )
    elif _weak(settings.jwt_secret):
        findings.append(
            BootFinding("error", "jwt_secret_weak", "JACKAL_JWT_SECRET is too short or low-entropy")
        )

    if settings.signing_key == DEV_SIGNING_KEY:
        findings.append(
            BootFinding(
                "error", "signing_key_default", "JACKAL_SIGNING_KEY is the public dev default"
            )
        )
    elif _weak(settings.signing_key):
        findings.append(
            BootFinding(
                "error", "signing_key_weak", "JACKAL_SIGNING_KEY is too short or low-entropy"
            )
        )

    if settings.jwt_secret == settings.signing_key:
        findings.append(
            BootFinding(
                "error",
                "keys_reused",
                "JACKAL_JWT_SECRET and JACKAL_SIGNING_KEY must be different values",
            )
        )

    # The seal key may be empty in dev (a dev key is derived and every seal is flagged dev_key),
    # but a production deployment must provide a real 32-byte Ed25519 seed.
    if not settings.seal_key:
        findings.append(
            BootFinding(
                "error" if settings.is_production() else "warning",
                "seal_key_unset",
                "JACKAL_SEAL_KEY is unset; seals are dev keys and must not be trusted",
            )
        )
    else:
        try:
            seed = base64.b64decode(settings.seal_key, validate=True)
            if len(seed) != 32:
                raise ValueError
        except (binascii.Error, ValueError):
            findings.append(
                BootFinding(
                    "error", "seal_key_invalid", "JACKAL_SEAL_KEY must be base64 of a 32-byte seed"
                )
            )

    if "*" in settings.cors_origins:
        findings.append(
            BootFinding(
                "error" if settings.is_production() else "warning",
                "cors_wildcard",
                "JACKAL_CORS_ORIGINS contains '*'; set the exact UI origin(s)",
            )
        )

    return findings


def enforce_boot(settings: Settings) -> list[BootFinding]:
    """Validate at startup. Raise in production on any error-level finding; return findings."""
    findings = check_settings(settings)
    if settings.is_production():
        errors = [f for f in findings if f.level == "error"]
        if errors:
            lines = "\n".join(f"  - [{f.code}] {f.message}" for f in errors)
            raise InsecureBootError(
                f"Refusing to boot in JACKAL_ENV='{settings.env}' with insecure configuration:\n"
                f"{lines}\n"
                "Set strong, unique secrets (see SECURITY.md). This guard is intentional."
            )
    return findings
