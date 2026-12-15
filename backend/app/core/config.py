"""Application settings, read from environment variables (see .env.example)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


@dataclass(frozen=True)
class Settings:
    app_name: str = "Jackal"
    database_url: str = field(
        default_factory=lambda: _env("JACKAL_DATABASE_URL", "sqlite:///./jackal.db")
    )
    jwt_secret: str = field(
        default_factory=lambda: _env("JACKAL_JWT_SECRET", "dev-only-change-me-in-env-0123456789")
    )
    jwt_algorithm: str = "HS256"
    signing_key: str = field(
        default_factory=lambda: _env("JACKAL_SIGNING_KEY", "dev-only-commission-signing-key")
    )
    # The Seal: base64 of a 32-byte Ed25519 seed. Unset means a dev key derived from signing_key.
    seal_key: str = field(default_factory=lambda: _env("JACKAL_SEAL_KEY", ""))
    jwt_ttl_minutes: int = field(default_factory=lambda: int(_env("JACKAL_JWT_TTL_MINUTES", "480")))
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


def get_settings() -> Settings:
    return Settings()
