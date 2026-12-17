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


def _flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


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
    # Operator assist (M9): mock (deterministic, no model) | ollama (a local model, opt-in).
    assist_backend: str = field(default_factory=lambda: _env("JACKAL_ASSIST_BACKEND", "mock"))
    # For `ollama`: a loopback Ollama address (e.g. port 11434 on 127.0.0.1) and the model name.
    assist_local_model_url: str = field(
        default_factory=lambda: _env("JACKAL_ASSIST_LOCAL_MODEL_URL", "")
    )
    assist_local_model: str = field(
        default_factory=lambda: _env("JACKAL_ASSIST_LOCAL_MODEL", "llama3.1:8b")
    )
    dossier_retention_days: int = field(
        default_factory=lambda: int(_env("JACKAL_DOSSIER_RETENTION_DAYS", "30"))
    )
    # Days after an engagement closes before its collected data is due for disposal.
    dispose_after_days: int = field(
        default_factory=lambda: int(_env("JACKAL_DISPOSE_AFTER_DAYS", "30"))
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

    # Operator single sign-on (OpenID Connect). Empty issuer = SSO off; the offline demo uses
    # local Argon2id accounts. See docs/SSO.md for the IdP-side setup (Entra ID, Okta, Google
    # Workspace).
    oidc_issuer: str = field(default_factory=lambda: _env("JACKAL_OIDC_ISSUER", "").rstrip("/"))
    oidc_client_id: str = field(default_factory=lambda: _env("JACKAL_OIDC_CLIENT_ID", ""))
    # Signing keys: a JWKS URL (fetched, cached, refreshed on an unknown key id) or a JWKS file
    # (air-gapped deployments, and the tests).
    oidc_jwks_url: str = field(default_factory=lambda: _env("JACKAL_OIDC_JWKS_URL", ""))
    oidc_jwks_file: str = field(default_factory=lambda: _env("JACKAL_OIDC_JWKS_FILE", ""))
    # Where the SPA sends the browser (authorization code + PKCE) and redeems the code.
    oidc_authorize_url: str = field(default_factory=lambda: _env("JACKAL_OIDC_AUTHORIZE_URL", ""))
    oidc_token_url: str = field(default_factory=lambda: _env("JACKAL_OIDC_TOKEN_URL", ""))
    # Confidential client: when set, the browser hands Jackal the authorization code and Jackal
    # redeems it server-side with this secret (needed for Google, which wants a secret even with
    # PKCE). Never sent to the browser.
    oidc_client_secret: str = field(default_factory=lambda: _env("JACKAL_OIDC_CLIENT_SECRET", ""))
    # Exact redirect URI the IdP sends the browser back to. Empty = each CORS origin + "/".
    oidc_redirect_uri: str = field(default_factory=lambda: _env("JACKAL_OIDC_REDIRECT_URI", ""))
    # Google Workspace: only accept accounts from this domain (the `hd` claim). Without it any
    # Google account, personal Gmail included, passes signature and audience checks.
    oidc_hosted_domain: str = field(
        default_factory=lambda: _env("JACKAL_OIDC_HOSTED_DOMAIN", "").strip().lower()
    )
    oidc_scopes: str = field(
        default_factory=lambda: _env("JACKAL_OIDC_SCOPES", "openid email profile")
    )
    oidc_label: str = field(default_factory=lambda: _env("JACKAL_OIDC_LABEL", "Sign in with SSO"))
    # Which ID-token claim names the operator ("email"; Entra ID usually "preferred_username").
    oidc_username_claim: str = field(
        default_factory=lambda: _env("JACKAL_OIDC_USERNAME_CLAIM", "email")
    )
    # Role mapping: IdP group/app-role value -> Jackal role, e.g.
    # "JackalLead=lead,JackalOperator=operator,JackalObserver=client_observer". When set, the IdP
    # is authoritative: a sign-in that maps to no role is refused, and a changed role is synced.
    oidc_role_claim: str = field(default_factory=lambda: _env("JACKAL_OIDC_ROLE_CLAIM", "roles"))
    oidc_role_map: str = field(default_factory=lambda: _env("JACKAL_OIDC_ROLE_MAP", ""))
    # Create an operator on first SSO sign-in (needs a mapped role). Off = pre-provisioned only.
    oidc_jit: bool = field(default_factory=lambda: _flag("JACKAL_OIDC_JIT", False))
    # Refuse an ID token whose `amr` claim shows no second factor.
    oidc_require_mfa: bool = field(default_factory=lambda: _flag("JACKAL_OIDC_REQUIRE_MFA", False))
    # An ID token is accepted once, and only this many seconds after the IdP issued it.
    oidc_max_age_seconds: int = field(
        default_factory=lambda: int(_env("JACKAL_OIDC_MAX_AGE_SECONDS", "600"))
    )
    # Local email + password sign-in. A production deployment with SSO must turn this off.
    local_login: bool = field(default_factory=lambda: _flag("JACKAL_LOCAL_LOGIN", True))

    # Browser session cookies are `Secure` + `__Host-` prefixed. Defaults on in staging/prod.
    cookie_secure_override: str = field(
        default_factory=lambda: _env("JACKAL_COOKIE_SECURE", "").strip().lower()
    )

    # Logs: "json" (one object per line, for a log pipeline) or "text". Defaults to json in
    # staging/prod and text in dev.
    log_format_override: str = field(
        default_factory=lambda: _env("JACKAL_LOG_FORMAT", "").strip().lower()
    )
    log_level: str = field(default_factory=lambda: _env("JACKAL_LOG_LEVEL", "INFO").upper())
    # Bearer token a Prometheus scraper presents on GET /metrics. Unset: /metrics is open in dev
    # and turned off (404) in staging/prod.
    metrics_token: str = field(default_factory=lambda: _env("JACKAL_METRICS_TOKEN", ""))

    @property
    def log_format(self) -> str:
        if self.log_format_override in {"json", "text"}:
            return self.log_format_override
        return "json" if self.is_production() else "text"

    @property
    def cookie_secure(self) -> bool:
        if self.cookie_secure_override:
            return self.cookie_secure_override in {"1", "true", "yes", "on"}
        return self.is_production()

    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer)

    def oidc_server_exchange(self) -> bool:
        """True when Jackal, not the browser, redeems the authorization code."""
        return bool(self.oidc_client_secret)

    def oidc_redirect_uris(self) -> list[str]:
        if self.oidc_redirect_uri:
            return [self.oidc_redirect_uri]
        return [o.strip().rstrip("/") + "/" for o in self.cors_origins if o.strip()]

    def is_production(self) -> bool:
        """True for staging/prod — the environments where the boot guard is fail-closed."""
        return self.env in PRODUCTION_ENVS


def get_settings() -> Settings:
    return Settings()
