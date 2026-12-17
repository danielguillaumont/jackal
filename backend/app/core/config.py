"""Application settings, read from environment variables (see .env.example)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

# Dev-only defaults. These are PUBLIC (they ship in this repo), so a deployment that leaves any of
# them in place in a non-dev environment is refused at boot — see app/core/boot.py. Keep them as
# named constants so the boot guard can recognise them exactly.
DEV_JWT_SECRET = "dev-only-change-me-in-env-0123456789"
DEV_SIGNING_KEY = "dev-only-commission-signing-key"
# Deployment environment. "dev" (default) is lenient; "staging"/"prod" are fail-closed.
PRODUCTION_ENVS = frozenset({"prod", "production", "staging", "stage"})


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


@dataclass(frozen=True)
class Settings:
    app_name: str = "Jackal"
    env: str = field(default_factory=lambda: _env("JACKAL_ENV", "dev").strip().lower())
    database_url: str = field(
        default_factory=lambda: _env("JACKAL_DATABASE_URL", "sqlite:///./jackal.db")
    )
    jwt_secret: str = field(default_factory=lambda: _env("JACKAL_JWT_SECRET", DEV_JWT_SECRET))
    jwt_algorithm: str = "HS256"
    signing_key: str = field(default_factory=lambda: _env("JACKAL_SIGNING_KEY", DEV_SIGNING_KEY))
    # The Seal: base64 of a 32-byte Ed25519 seed. Unset means a dev key derived from signing_key.
    seal_key: str = field(default_factory=lambda: _env("JACKAL_SEAL_KEY", ""))
    # Field-encryption key for dossier data at rest: base64 of 32 bytes. Empty derives a key
    # from signing_key via HKDF, so the offline demo needs no extra secret.
    dossier_key: str = field(default_factory=lambda: _env("JACKAL_DOSSIER_KEY", ""))
    jwt_ttl_minutes: int = field(default_factory=lambda: int(_env("JACKAL_JWT_TTL_MINUTES", "60")))
    # Step-up: destructive actions (revoke, account-disable) require a token issued within this
    # window; otherwise the operator must re-authenticate. Defeats a stolen long-lived token.
    step_up_window_minutes: int = field(
        default_factory=lambda: int(_env("JACKAL_STEP_UP_WINDOW_MINUTES", "5"))
    )
    fixtures_dir: Path = field(
        default_factory=lambda: Path(_env("JACKAL_FIXTURES_DIR", str(REPO_ROOT / "fixtures")))
    )
    osint_connector: str = field(default_factory=lambda: _env("JACKAL_OSINT_CONNECTOR", "mock"))
    web_connector: str = field(default_factory=lambda: _env("JACKAL_WEB_CONNECTOR", "mock"))
    # Attack-surface enrichment for org targets (M9): mock (synthetic scan) | nmap (stub) | off.
    nmap_connector: str = field(default_factory=lambda: _env("JACKAL_NMAP_CONNECTOR", "mock"))
    # The Local Asset: loopback URL of a local Ollama server for Mirage. Empty = off (default).
    mirage_local_model_url: str = field(
        default_factory=lambda: _env("JACKAL_MIRAGE_LOCAL_MODEL_URL", "")
    )
    # Operator assist (M9): mock (deterministic, no model) | ollama (roadmap stub, opt-in).
    assist_backend: str = field(default_factory=lambda: _env("JACKAL_ASSIST_BACKEND", "mock"))
    dossier_retention_days: int = field(
        default_factory=lambda: int(_env("JACKAL_DOSSIER_RETENTION_DAYS", "30"))
    )
    # Login throttle: after `login_max_failures` failed sign-ins for one identity within
    # `login_window_seconds`, lock that identity out for `login_lockout_seconds`.
    login_max_failures: int = field(
        default_factory=lambda: int(_env("JACKAL_LOGIN_MAX_FAILURES", "10"))
    )
    login_window_seconds: int = field(
        default_factory=lambda: int(_env("JACKAL_LOGIN_WINDOW_SECONDS", "300"))
    )
    login_lockout_seconds: int = field(
        default_factory=lambda: int(_env("JACKAL_LOGIN_LOCKOUT_SECONDS", "300"))
    )
    # Reject any request whose body exceeds this many bytes (DoS guard). Default 1 MiB.
    max_request_bytes: int = field(
        default_factory=lambda: int(_env("JACKAL_MAX_REQUEST_BYTES", str(1024 * 1024)))
    )
    # Log-upload routes (The Test Fire, The Courier) take real exports, so they get their own,
    # larger cap. Default 25 MiB; the routes also cap the number of parsed events.
    max_upload_bytes: int = field(
        default_factory=lambda: int(_env("JACKAL_MAX_UPLOAD_BYTES", str(25 * 1024 * 1024)))
    )
    # Hard cap on rows any list endpoint returns in one page (DoS guard).
    max_page_size: int = field(default_factory=lambda: int(_env("JACKAL_MAX_PAGE_SIZE", "500")))
    cors_origins: list[str] = field(
        default_factory=lambda: _env(
            "JACKAL_CORS_ORIGINS", "http://localhost:5173,http://localhost:8088"
        ).split(",")
    )
    # Watchlist of hosting/VPS ASNs for the `det-hosting-asn` identity detection (its KQL leaves
    # `<hosting_asns>` for the tenant to fill). The default is the stand-in "hosting" ASN used by
    # the synthetic fixtures; set real values per engagement.
    hosting_asns: list[int] = field(
        default_factory=lambda: [
            int(x) for x in _env("JACKAL_HOSTING_ASNS", "65001").split(",") if x.strip()
        ]
    )

    def is_production(self) -> bool:
        """True for staging/prod — the environments where the boot guard is fail-closed."""
        return self.env in PRODUCTION_ENVS


def get_settings() -> Settings:
    return Settings()
