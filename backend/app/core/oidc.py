"""Operator single sign-on: OpenID Connect ID-token verification and user mapping.

Jackal's demo signs operators in with local Argon2id accounts so it runs offline. A real red team
signs in through its own identity provider (Entra ID, Okta, Google Workspace) with the IdP's MFA
and its joiner/mover/leaver process, and turns local passwords off. This module is that path.

Flow: the SPA runs the authorization-code flow with PKCE against the IdP. It either redeems the
code itself and posts the ID token here, or (confidential client, e.g. Google Workspace) posts the
code and Jackal redeems it with the client secret (`redeem_code`). Either way the nonce the
browser generated comes with it. Jackal never sees an IdP password. It verifies:

- the signature, against the IdP's published JWKS, with an asymmetric algorithm only (`none` and
  HMAC are refused, so a token can't be signed with a public key used as a shared secret);
- `iss`, `aud` (and `azp` when several audiences), `exp`, `nbf`, `iat`, with 60s of clock skew;
- `nonce` equal to the one the browser generated (binds the token to this sign-in attempt);
- freshness: `iat` no older than `JACKAL_OIDC_MAX_AGE_SECONDS`, and each token accepted once
  (a replay cache keyed on issuer + subject + nonce), so a leaked ID token can't be re-exchanged;
- optionally `amr` showing a second factor (`JACKAL_OIDC_REQUIRE_MFA`).

Then it maps the token to an operator: by the username claim, pre-provisioned or created
just-in-time, with the role taken from the IdP's group/app-role claim when a role map is set.
Every refusal carries a machine-readable reason, like the authorization gate's.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jwt
from sqlalchemy import delete, func
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, col, select

from app.core.config import Settings
from app.models.auth_state import SsoReplay
from app.models.enums import Role
from app.models.user import User

# Asymmetric only. HS* would let anyone holding the (public) JWKS forge a token.
ALLOWED_ALGORITHMS = frozenset(
    {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
)
CLOCK_SKEW_SECONDS = 60
JWKS_CACHE_SECONDS = 3600
JWKS_MIN_REFRESH_SECONDS = 60
# `amr` values (RFC 8176) that mean a second factor or a phishing-resistant authenticator.
MFA_AMR = frozenset({"mfa", "hwk", "swk", "otp", "sms", "fido", "face", "fpt", "iris", "sc"})
# A stored hash no password can ever verify against: SSO-only accounts have no local password.
SSO_ONLY_HASH = "!sso-only"
# Google issues ID tokens with either spelling of its issuer.
GOOGLE_ISSUERS = ("https://accounts.google.com", "accounts.google.com")
# Least privilege wins when the IdP maps one person to several Jackal roles.
_PRIVILEGE = {Role.client_observer: 0, Role.operator: 1, Role.lead: 2}


class OidcError(Exception):
    """A refused SSO sign-in. `reason` is machine-readable and safe to return to the client."""

    def __init__(self, reason: str, status: int = 401) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status = status


# --- signing keys ------------------------------------------------------------------------------


Fetcher = Callable[[str], bytes]


def _http_get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310 (https enforced at boot)
        body: bytes = resp.read(1024 * 1024)
        return body


class JwksCache:
    """The IdP's signing keys, from a file or a URL.

    A URL is cached for an hour and refetched early when a token names a key id we don't hold
    (the IdP rotated its keys), at most once a minute so a flood of junk key ids can't turn
    Jackal into a request amplifier against the IdP.
    """

    def __init__(self, settings: Settings, fetch: Fetcher = _http_get) -> None:
        self._settings = settings
        self._fetch = fetch
        self._keys: dict[str, jwt.PyJWK] = {}
        self._loaded_at = 0.0
        self._lock = threading.Lock()

    def _load(self) -> None:
        if self._settings.oidc_jwks_file:
            raw = Path(self._settings.oidc_jwks_file).read_bytes()
        elif self._settings.oidc_jwks_url:
            raw = self._fetch(self._settings.oidc_jwks_url)
        else:
            raise OidcError("sso_not_configured", 503)
        try:
            keyset = jwt.PyJWKSet.from_dict(json.loads(raw))
        except (ValueError, jwt.PyJWKSetError) as exc:
            raise OidcError("jwks_unreadable", 503) from exc
        keys: dict[str, jwt.PyJWK] = {}
        for index, key in enumerate(keyset.keys):
            if key.public_key_use not in (None, "sig"):
                continue
            keys[key.key_id or f"#{index}"] = key
        self._keys = keys
        self._loaded_at = time.monotonic()

    def get(self, kid: str | None) -> jwt.PyJWK:
        with self._lock:
            age = time.monotonic() - self._loaded_at
            if not self._keys or age > JWKS_CACHE_SECONDS:
                self._load()
            key = self._pick(kid)
            if key is None and age > JWKS_MIN_REFRESH_SECONDS:
                self._load()
                key = self._pick(kid)
        if key is None:
            raise OidcError("unknown_signing_key")
        return key

    def _pick(self, kid: str | None) -> jwt.PyJWK | None:
        if kid:
            return self._keys.get(kid)
        # A token without a key id is accepted only when the IdP publishes exactly one key.
        return next(iter(self._keys.values())) if len(self._keys) == 1 else None


# --- replay cache ------------------------------------------------------------------------------


class ReplayCache:
    """Remembers accepted (issuer, subject, nonce) triples until the token could no longer pass
    the freshness check anyway, so each ID token signs someone in exactly once.

    The cache is a database table (`ssoreplay`) so that every API replica shares it: a captured
    token redeemed on one replica is refused on all of them. The primary key makes the claim
    atomic: two replicas racing on the same token both try to insert, and only one succeeds."""

    def __init__(self, session: Session, now_fn: Callable[[], float] = time.time) -> None:
        self._session = session
        self._now = now_fn

    def claim(self, key: str, until: float) -> bool:
        digest = hashlib.sha256(key.encode()).hexdigest()
        now = self._now()
        # Expired entries can't be replayed anyway (the token is too old), so clear them first;
        # that also frees this key if an old token happened to carry the same triple.
        self._session.execute(delete(SsoReplay).where(col(SsoReplay.expires) <= now))
        self._session.add(SsoReplay(key=digest, expires=until))
        try:
            self._session.commit()
        except IntegrityError:
            self._session.rollback()
            return False
        return True


# --- server-side code exchange (confidential client) -----------------------------------------


Poster = Callable[[str, dict[str, str]], tuple[int, bytes]]


def http_post_form(url: str, form: dict[str, str]) -> tuple[int, bytes]:
    data = urllib.parse.urlencode(form).encode()
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 (https at boot)
            body: bytes = resp.read(1024 * 1024)
            return resp.status, body
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(64 * 1024)
    except (urllib.error.URLError, TimeoutError) as exc:
        raise OidcError("idp_unreachable", 502) from exc


def redeem_code(
    code: str,
    code_verifier: str,
    redirect_uri: str,
    settings: Settings,
    post: Poster = http_post_form,
) -> str:
    """Redeem an authorization code at the IdP's token endpoint with the client secret, and
    return the ID token. The browser never holds the secret or the IdP's access token: Jackal
    keeps only the ID token, verifies it like any other, and discards the rest."""
    if not settings.oidc_server_exchange() or not settings.oidc_token_url:
        raise OidcError("server_exchange_not_configured", 503)
    if redirect_uri not in settings.oidc_redirect_uris():
        # The IdP checks this too; refusing here stops Jackal being used to redeem codes that
        # were issued to some other redirect.
        raise OidcError("redirect_uri_not_allowed", 400)
    status, body = post(
        settings.oidc_token_url,
        {
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": code_verifier,
            "redirect_uri": redirect_uri,
            "client_id": settings.oidc_client_id,
            "client_secret": settings.oidc_client_secret,
        },
    )
    try:
        payload = json.loads(body)
    except ValueError:
        payload = {}
    if status != 200:
        # Pass the IdP's OAuth error code through (e.g. invalid_grant); never its description,
        # which can echo request values.
        error = payload.get("error") if isinstance(payload, dict) else None
        reason = (
            error if isinstance(error, str) and error.isidentifier() else "code_exchange_failed"
        )
        raise OidcError(f"idp_{reason}", 401)
    id_token = payload.get("id_token") if isinstance(payload, dict) else None
    if not isinstance(id_token, str):
        raise OidcError("no_id_token", 502)
    return id_token


# --- verification ------------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifiedIdentity:
    username: str
    role: Role | None
    claims: dict[str, Any]
    # When the IdP last actually authenticated the person (OIDC `auth_time`); 0 if unknown.
    auth_time: int = 0


def _issuers(settings: Settings) -> list[str]:
    if settings.oidc_issuer in GOOGLE_ISSUERS:
        return list(GOOGLE_ISSUERS)
    return [settings.oidc_issuer]


def _verify_signature(token: str, settings: Settings, keys: JwksCache) -> dict[str, Any]:
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise OidcError("malformed_token") from exc
    alg = header.get("alg")
    if alg not in ALLOWED_ALGORITHMS:
        raise OidcError("algorithm_not_allowed")
    key = keys.get(header.get("kid"))
    if key.algorithm_name and key.algorithm_name != alg and key.algorithm_name != "EdDSA":
        raise OidcError("algorithm_key_mismatch")
    try:
        claims: dict[str, Any] = jwt.decode(
            token,
            key.key,
            algorithms=[alg],
            audience=settings.oidc_client_id,
            issuer=_issuers(settings),
            leeway=CLOCK_SKEW_SECONDS,
            options={"require": ["iss", "aud", "sub", "exp", "iat"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise OidcError("token_expired") from exc
    except jwt.ImmatureSignatureError as exc:
        raise OidcError("token_not_yet_valid") from exc
    except jwt.InvalidAudienceError as exc:
        raise OidcError("wrong_audience") from exc
    except jwt.InvalidIssuerError as exc:
        raise OidcError("wrong_issuer") from exc
    except jwt.InvalidSignatureError as exc:
        raise OidcError("bad_signature") from exc
    except jwt.MissingRequiredClaimError as exc:
        raise OidcError("missing_claim") from exc
    except jwt.PyJWTError as exc:
        raise OidcError("invalid_token") from exc
    return claims


def _roles_from(claims: dict[str, Any], settings: Settings) -> Role | None:
    mapping: dict[str, Role] = {}
    for pair in settings.oidc_role_map.split(","):
        if "=" in pair:
            source, target = (p.strip() for p in pair.split("=", 1))
            mapping[source] = Role(target)
    value = claims.get(settings.oidc_role_claim)
    values = value if isinstance(value, list) else [value] if isinstance(value, str) else []
    granted = {mapping[v] for v in values if isinstance(v, str) and v in mapping}
    if not granted:
        return None
    return min(granted, key=lambda r: _PRIVILEGE[r])


def verify_id_token(
    token: str, nonce: str, settings: Settings, keys: JwksCache, replay: ReplayCache
) -> VerifiedIdentity:
    """Verify an ID token end to end. Raises OidcError with a reason; never returns a partial."""
    if not settings.oidc_enabled() or not settings.oidc_client_id:
        raise OidcError("sso_not_configured", 503)
    claims = _verify_signature(token, settings, keys)

    aud = claims.get("aud")
    if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != settings.oidc_client_id:
        raise OidcError("wrong_authorized_party")
    token_nonce = claims.get("nonce")
    if not isinstance(token_nonce, str) or not hmac.compare_digest(
        token_nonce.encode(), nonce.encode()
    ):
        raise OidcError("nonce_mismatch")
    now = time.time()
    issued = float(claims["iat"])
    if now - issued > settings.oidc_max_age_seconds + CLOCK_SKEW_SECONDS:
        raise OidcError("token_too_old")
    if settings.oidc_require_mfa:
        amr = claims.get("amr")
        if not isinstance(amr, list) or not MFA_AMR.intersection(str(a).lower() for a in amr):
            raise OidcError("mfa_required", 403)

    if settings.oidc_hosted_domain:
        hd = claims.get("hd")
        if not isinstance(hd, str) or hd.lower() != settings.oidc_hosted_domain:
            raise OidcError("wrong_hosted_domain", 403)

    claim = settings.oidc_username_claim
    username = claims.get(claim)
    if not isinstance(username, str) or "@" not in username:
        raise OidcError("no_username")
    if claim == "email" and claims.get("email_verified") is False:
        raise OidcError("email_unverified", 403)

    replay_key = f"{claims['iss']}|{claims['sub']}|{token_nonce}"
    until = issued + settings.oidc_max_age_seconds + 2 * CLOCK_SKEW_SECONDS
    if not replay.claim(replay_key, until):
        raise OidcError("token_replayed")

    auth_time = claims.get("auth_time")
    trusted_auth_time = (
        int(auth_time)
        if isinstance(auth_time, int | float) and 0 < auth_time <= now + CLOCK_SKEW_SECONDS
        else 0
    )
    return VerifiedIdentity(
        username=username.strip().lower(),
        role=_roles_from(claims, settings),
        claims=claims,
        auth_time=trusted_auth_time,
    )


def resolve_user(session: Session, identity: VerifiedIdentity, settings: Settings) -> User:
    """Map a verified identity to an operator account: match, sync role, or create (JIT)."""
    role_authoritative = bool(settings.oidc_role_map.strip())
    if role_authoritative and identity.role is None:
        raise OidcError("no_role_assigned", 403)

    user = session.exec(select(User).where(func.lower(User.email) == identity.username)).first()
    if user is None:
        if not settings.oidc_jit:
            raise OidcError("not_provisioned", 403)
        if identity.role is None:
            raise OidcError("no_role_assigned", 403)
        name = identity.claims.get("name")
        user = User(
            email=identity.username,
            display_name=name if isinstance(name, str) else identity.username,
            hashed_password=SSO_ONLY_HASH,
            role=identity.role,
        )
        session.add(user)
        session.commit()
        session.refresh(user)
        return user

    if not user.is_active:
        raise OidcError("account_disabled", 403)
    if role_authoritative and identity.role is not None and identity.role != user.role:
        # Mover: the IdP changed the operator's role. A downgrade also revokes every token
        # minted under the old role.
        if _PRIVILEGE[identity.role] < _PRIVILEGE[user.role]:
            user.token_version += 1
        user.role = identity.role
        session.add(user)
        session.commit()
        session.refresh(user)
    return user
