"""Operator SSO (OpenID Connect): ID-token verification, user mapping, and the boot posture.

Every test runs offline: a local RSA key plays the IdP, and its public half is served to Jackal
as a JWKS file.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.core.boot import check_settings
from app.core.config import Settings
from app.core.db import get_session
from app.core.oidc import SSO_ONLY_HASH, JwksCache, OidcError
from app.core.security import hash_password
from app.main import create_app
from app.models.enums import Role
from app.models.user import User

ISSUER = "https://idp.example.test/tenant"
CLIENT_ID = "jackal-spa"
ROLE_MAP = "JackalLead=lead,JackalOperator=operator,JackalObserver=client_observer"


class Idp:
    """A stand-in identity provider: signs ID tokens with a key Jackal trusts via JWKS."""

    def __init__(self, tmp: Path) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = "key-1"
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key()))
        jwk.update(kid=self.kid, use="sig", alg="RS256")
        self.jwks_path = tmp / "jwks.json"
        self.jwks_path.write_text(json.dumps({"keys": [jwk]}))

    def token(self, nonce: str, key: Any = None, headers: dict | None = None, **over: Any) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": "idp-subject-" + secrets.token_hex(4),
            "iat": now,
            "nbf": now,
            "exp": now + 600,
            "nonce": nonce,
            "email": "operator@jackal.test",
            "email_verified": True,
            "name": "Ops Person",
            "roles": ["JackalOperator"],
            "amr": ["pwd", "mfa"],
        }
        claims.update(over)
        claims = {k: v for k, v in claims.items() if v is not None}
        hdr = {"kid": self.kid, **(headers or {})}
        alg = hdr.pop("alg", "RS256")
        return jwt.encode(claims, key or self.key, algorithm=alg, headers=hdr)


@pytest.fixture
def idp(tmp_path: Path) -> Idp:
    return Idp(tmp_path)


def _configure(monkeypatch: pytest.MonkeyPatch, idp: Idp, **env: str) -> None:
    base = {
        "JACKAL_OIDC_ISSUER": ISSUER,
        "JACKAL_OIDC_CLIENT_ID": CLIENT_ID,
        "JACKAL_OIDC_JWKS_FILE": str(idp.jwks_path),
        "JACKAL_OIDC_AUTHORIZE_URL": ISSUER + "/authorize",
        "JACKAL_OIDC_TOKEN_URL": ISSUER + "/token",
        "JACKAL_OIDC_ROLE_MAP": ROLE_MAP,
    }
    base.update(env)
    for k, v in base.items():
        monkeypatch.setenv(k, v)


@pytest.fixture
def make_client(engine, monkeypatch: pytest.MonkeyPatch, idp: Idp):  # type: ignore[no-untyped-def]
    clients: list[TestClient] = []

    def build(**env: str) -> TestClient:
        _configure(monkeypatch, idp, **env)
        app = create_app()

        def _session() -> Iterator[Session]:
            with Session(engine) as s:
                yield s

        app.dependency_overrides[get_session] = _session
        c = TestClient(app)
        clients.append(c)
        return c

    yield build
    for c in clients:
        c.close()


@pytest.fixture
def operator(session: Session) -> User:
    u = User(
        email="operator@jackal.test",
        display_name="Operator",
        hashed_password=hash_password("password"),
        role=Role.operator,
    )
    session.add(u)
    session.commit()
    session.refresh(u)
    return u


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _nonce() -> str:
    return secrets.token_urlsafe(24)


def _sign_in(client: TestClient, token: str, nonce: str) -> Any:
    return client.post("/auth/oidc", json={"id_token": token, "nonce": nonce})


def _reason(resp: Any) -> str:
    return str(resp.json()["detail"]["reason"])


# --- happy path --------------------------------------------------------------------------------


def test_sso_sign_in_issues_a_jackal_session(make_client, idp: Idp, operator: User) -> None:  # type: ignore[no-untyped-def]
    client = make_client()
    n = _nonce()
    resp = _sign_in(client, idp.token(n), n)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["user"]["email"] == "operator@jackal.test"
    me = client.get("/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"})
    assert me.status_code == 200 and me.json()["role"] == "operator"


def test_auth_config_advertises_sso_and_hides_nothing_secret(make_client) -> None:  # type: ignore[no-untyped-def]
    cfg = make_client(JACKAL_LOCAL_LOGIN="off").get("/auth/config").json()
    assert cfg["local_login"] is False
    assert cfg["sso"]["client_id"] == CLIENT_ID
    assert cfg["sso"]["authorize_url"].endswith("/authorize")
    assert "jwks" not in json.dumps(cfg).lower()


def test_auth_config_without_sso(client) -> None:  # type: ignore[no-untyped-def]
    assert client.get("/auth/config").json() == {"local_login": True, "sso": None}


def test_username_match_is_case_insensitive(make_client, idp: Idp, operator: User) -> None:  # type: ignore[no-untyped-def]
    n = _nonce()
    resp = _sign_in(make_client(), idp.token(n, email="Operator@Jackal.TEST"), n)
    assert resp.status_code == 200


def test_entra_style_username_claim(make_client, idp: Idp, operator: User) -> None:  # type: ignore[no-untyped-def]
    client = make_client(JACKAL_OIDC_USERNAME_CLAIM="preferred_username")
    n = _nonce()
    token = idp.token(n, email=None, preferred_username="operator@jackal.test")
    assert _sign_in(client, token, n).status_code == 200


def test_ec_keys_verify(make_client, idp: Idp, operator: User, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    ec_key = ec.generate_private_key(ec.SECP256R1())
    jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(ec_key.public_key()))
    jwk.update(kid="ec-1", use="sig", alg="ES256")
    path = tmp_path / "ec.json"
    path.write_text(json.dumps({"keys": [jwk]}))
    client = make_client(JACKAL_OIDC_JWKS_FILE=str(path))
    n = _nonce()
    token = idp.token(n, key=ec_key, headers={"kid": "ec-1", "alg": "ES256"})
    assert _sign_in(client, token, n).status_code == 200


# --- token refusals ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"aud": "some-other-app"}, "wrong_audience"),
        ({"iss": "https://evil.example/tenant"}, "wrong_issuer"),
        ({"exp": int(time.time()) - 3600, "iat": int(time.time()) - 7200}, "token_expired"),
        ({"nbf": int(time.time()) + 3600}, "token_not_yet_valid"),
        ({"iat": int(time.time()) - 3600, "exp": int(time.time()) + 600}, "token_too_old"),
        ({"aud": [CLIENT_ID, "other"], "azp": "other"}, "wrong_authorized_party"),
        ({"sub": None}, "missing_claim"),
        ({"email": "not-an-address"}, "no_username"),
        ({"email_verified": False}, "email_unverified"),
    ],
)
def test_token_claims_are_enforced(make_client, idp: Idp, operator: User, over, reason) -> None:  # type: ignore[no-untyped-def]
    n = _nonce()
    resp = _sign_in(make_client(), idp.token(n, **over), n)
    assert resp.status_code in (401, 403)
    assert _reason(resp) == reason


def test_nonce_must_match_this_sign_in(make_client, idp: Idp, operator: User) -> None:  # type: ignore[no-untyped-def]
    resp = _sign_in(make_client(), idp.token(_nonce()), _nonce())
    assert _reason(resp) == "nonce_mismatch"


def test_an_id_token_signs_in_exactly_once(make_client, idp: Idp, operator: User) -> None:  # type: ignore[no-untyped-def]
    client = make_client()
    n = _nonce()
    token = idp.token(n)
    assert _sign_in(client, token, n).status_code == 200
    replay = _sign_in(client, token, n)
    assert replay.status_code == 401 and _reason(replay) == "token_replayed"


def test_signature_from_an_untrusted_key_is_refused(make_client, idp: Idp, operator: User) -> None:  # type: ignore[no-untyped-def]
    forger = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    n = _nonce()
    assert _reason(_sign_in(make_client(), idp.token(n, key=forger), n)) == "bad_signature"


def test_unknown_key_id_is_refused(make_client, idp: Idp, operator: User) -> None:  # type: ignore[no-untyped-def]
    n = _nonce()
    token = idp.token(n, headers={"kid": "rotated-away"})
    assert _reason(_sign_in(make_client(), token, n)) == "unknown_signing_key"


def test_hmac_and_none_algorithms_are_refused(make_client, idp: Idp, operator: User) -> None:  # type: ignore[no-untyped-def]
    # The classic confusion attack: sign HS256 with the IdP's *public* key as the shared secret.
    client = make_client()
    n = _nonce()
    # PyJWT refuses to build that token, so build it by hand.
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": idp.kid}).encode())
    claims = jwt.decode(idp.token(n), options={"verify_signature": False})
    payload = _b64(json.dumps(claims).encode())
    mac = hmac.new(idp.jwks_path.read_bytes(), f"{header}.{payload}".encode(), hashlib.sha256)
    hs = f"{header}.{payload}.{_b64(mac.digest())}"
    assert _reason(_sign_in(client, hs, n)) == "algorithm_not_allowed"
    none_header = _b64(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    unsigned = f"{none_header}.{payload}."
    assert _reason(_sign_in(client, unsigned, n)) == "algorithm_not_allowed"


def test_garbage_is_malformed(make_client) -> None:  # type: ignore[no-untyped-def]
    resp = _sign_in(make_client(), "x" * 40, _nonce())
    assert resp.status_code == 401 and _reason(resp) == "malformed_token"


def test_mfa_can_be_required(make_client, idp: Idp, operator: User) -> None:  # type: ignore[no-untyped-def]
    client = make_client(JACKAL_OIDC_REQUIRE_MFA="on")
    n = _nonce()
    resp = _sign_in(client, idp.token(n, amr=["pwd"]), n)
    assert resp.status_code == 403 and _reason(resp) == "mfa_required"
    n = _nonce()
    assert _sign_in(client, idp.token(n, amr=["pwd", "hwk"]), n).status_code == 200


def test_sso_off_is_a_clean_503(client) -> None:  # type: ignore[no-untyped-def]
    resp = client.post("/auth/oidc", json={"id_token": "a" * 40, "nonce": _nonce()})
    assert resp.status_code == 503 and _reason(resp) == "sso_not_configured"


# --- user mapping ------------------------------------------------------------------------------


def test_unprovisioned_user_is_refused_without_jit(make_client, idp: Idp) -> None:  # type: ignore[no-untyped-def]
    n = _nonce()
    resp = _sign_in(make_client(), idp.token(n, email="stranger@jackal.test"), n)
    assert resp.status_code == 403 and _reason(resp) == "not_provisioned"


def test_jit_creates_an_sso_only_operator_with_the_idp_role(
    make_client, idp: Idp, session: Session
) -> None:  # type: ignore[no-untyped-def]
    client = make_client(JACKAL_OIDC_JIT="on")
    n = _nonce()
    token = idp.token(n, email="new.lead@jackal.test", roles=["JackalLead"])
    resp = _sign_in(client, token, n)
    assert resp.status_code == 200 and resp.json()["user"]["role"] == "lead"
    made = session.exec(select(User).where(User.email == "new.lead@jackal.test")).one()
    assert made.hashed_password == SSO_ONLY_HASH
    # An SSO-only account has no local password, so the password route can never open it.
    local = client.post(
        "/auth/login", json={"email": "new.lead@jackal.test", "password": SSO_ONLY_HASH}
    )
    assert local.status_code == 401


def test_no_mapped_role_is_refused(make_client, idp: Idp, operator: User) -> None:  # type: ignore[no-untyped-def]
    n = _nonce()
    resp = _sign_in(make_client(), idp.token(n, roles=["SomeUnrelatedGroup"]), n)
    assert resp.status_code == 403 and _reason(resp) == "no_role_assigned"


def test_conflicting_roles_resolve_to_least_privilege(
    make_client, idp: Idp, operator: User
) -> None:  # type: ignore[no-untyped-def]
    n = _nonce()
    token = idp.token(n, roles=["JackalLead", "JackalObserver"])
    assert _sign_in(make_client(), token, n).json()["user"]["role"] == "client_observer"


def test_role_downgrade_syncs_and_revokes_old_tokens(
    make_client, idp: Idp, operator: User, session: Session
) -> None:  # type: ignore[no-untyped-def]
    client = make_client()
    n = _nonce()
    first = _sign_in(client, idp.token(n), n).json()["access_token"]
    n = _nonce()
    again = _sign_in(client, idp.token(n, roles=["JackalObserver"]), n)
    assert again.json()["user"]["role"] == "client_observer"
    old = client.get("/auth/me", headers={"Authorization": f"Bearer {first}"})
    assert old.status_code == 401  # minted under the operator role, now revoked
    session.refresh(operator)
    assert operator.role == Role.client_observer


def test_disabled_account_is_refused(
    make_client, idp: Idp, operator: User, session: Session
) -> None:  # type: ignore[no-untyped-def]
    operator.is_active = False
    session.add(operator)
    session.commit()
    n = _nonce()
    resp = _sign_in(make_client(), idp.token(n), n)
    assert resp.status_code == 403 and _reason(resp) == "account_disabled"


def test_local_login_can_be_switched_off(make_client, operator: User) -> None:  # type: ignore[no-untyped-def]
    client = make_client(JACKAL_LOCAL_LOGIN="off")
    resp = client.post(
        "/auth/login", json={"email": "operator@jackal.test", "password": "password"}
    )
    assert resp.status_code == 403 and resp.json()["detail"] == "local_login_disabled"


# --- signing-key cache -------------------------------------------------------------------------


def test_jwks_url_is_cached_and_refetched_on_rotation(idp: Idp) -> None:
    calls: list[str] = []
    payload = {"body": idp.jwks_path.read_bytes()}

    def fetch(url: str) -> bytes:
        calls.append(url)
        return payload["body"]

    settings = replace(Settings(), oidc_jwks_url=ISSUER + "/keys", oidc_jwks_file="")
    cache = JwksCache(settings, fetch=fetch)
    cache.get(idp.kid)
    cache.get(idp.kid)
    assert len(calls) == 1  # cached
    with pytest.raises(OidcError):
        cache.get("new-kid")  # unknown, and too soon to refetch: no amplification
    assert len(calls) == 1
    cache._loaded_at -= 120  # a minute later the IdP has rotated
    jwk = json.loads(payload["body"])
    jwk["keys"][0]["kid"] = "new-kid"
    payload["body"] = json.dumps(jwk).encode()
    assert cache.get("new-kid").key_id == "new-kid"
    assert len(calls) == 2


# --- boot posture ------------------------------------------------------------------------------


def _codes(settings: Settings) -> dict[str, str]:
    return {f.code: f.level for f in check_settings(settings)}


def _sso(**over: Any) -> Settings:
    base: dict[str, Any] = dict(
        oidc_issuer=ISSUER,
        oidc_client_id=CLIENT_ID,
        oidc_jwks_url=ISSUER + "/keys",
        oidc_role_map=ROLE_MAP,
        local_login=False,
    )
    base.update(over)
    return replace(Settings(), **base)


def test_boot_clean_sso_config_has_no_sso_findings() -> None:
    codes = _codes(_sso(env="prod"))
    assert not {c for c in codes if c.startswith(("oidc", "local_login", "sso", "no_sign"))}


def test_boot_prod_refuses_sso_with_local_passwords_left_on() -> None:
    assert _codes(_sso(env="prod", local_login=True))["local_login_with_sso"] == "error"
    assert _codes(_sso(env="dev", local_login=True))["local_login_with_sso"] == "warning"


def test_boot_refuses_incomplete_or_unsafe_sso() -> None:
    assert "oidc_client_id_unset" in _codes(_sso(oidc_client_id=""))
    assert "oidc_jwks_unset" in _codes(_sso(oidc_jwks_url=""))
    assert "oidc_not_https" in _codes(_sso(env="prod", oidc_jwks_url="http://idp/keys"))
    assert "oidc_role_map_invalid" in _codes(_sso(oidc_role_map="Admins=superuser"))
    assert "oidc_jit_without_roles" in _codes(_sso(oidc_jit=True, oidc_role_map=""))


def test_boot_refuses_a_deployment_nobody_can_sign_in_to() -> None:
    s = replace(Settings(), oidc_issuer="", local_login=False)
    assert _codes(s)["no_sign_in_method"] == "error"


def test_boot_flags_prod_without_sso_as_advisory() -> None:
    s = replace(Settings(), env="prod", oidc_issuer="", local_login=True)
    assert _codes(s)["sso_unset"] == "warning"


# --- server-side code exchange (Google Workspace and other confidential clients) ---------------

CLIENT_SECRET = "GOCSPX-test-only-" + "k3Qm9VzX2pL7wRt5Ny8Bc"
REDIRECT = "http://localhost:5173/"
VERIFIER = "v" * 43


class TokenEndpoint:
    """Stands in for the IdP's token endpoint and records what Jackal sent it."""

    def __init__(self, respond: Any) -> None:
        self.respond = respond
        self.calls: list[tuple[str, dict[str, str]]] = []

    def __call__(self, url: str, form: dict[str, str]) -> tuple[int, bytes]:
        self.calls.append((url, form))
        status, body = self.respond(form)
        return status, json.dumps(body).encode()


def _server_client(make_client, endpoint: TokenEndpoint, **env: str) -> TestClient:  # type: ignore[no-untyped-def]
    client: TestClient = make_client(JACKAL_OIDC_CLIENT_SECRET=CLIENT_SECRET, **env)
    client.app.state.oidc_token_post = endpoint  # type: ignore[attr-defined]
    return client


def _code_sign_in(client: TestClient, nonce: str, redirect: str = REDIRECT) -> Any:
    return client.post(
        "/auth/oidc/code",
        json={
            "code": "auth-code-123",
            "code_verifier": VERIFIER,
            "redirect_uri": redirect,
            "nonce": nonce,
        },
    )


def test_server_exchange_redeems_the_code_with_the_secret(
    make_client, idp: Idp, operator: User
) -> None:  # type: ignore[no-untyped-def]
    n = _nonce()
    endpoint = TokenEndpoint(lambda form: (200, {"id_token": idp.token(n), "access_token": "x"}))
    client = _server_client(make_client, endpoint)
    resp = _code_sign_in(client, n)
    assert resp.status_code == 200, resp.text
    url, form = endpoint.calls[0]
    assert url == ISSUER + "/token"
    assert form["client_secret"] == CLIENT_SECRET
    assert form["code_verifier"] == VERIFIER and form["grant_type"] == "authorization_code"
    # The IdP's access token is not passed on; only Jackal's own session is returned.
    assert set(resp.json()) == {"access_token", "token_type", "user"}
    assert resp.json()["access_token"] != "x"


def test_config_says_server_exchange_and_never_leaks_the_secret(make_client) -> None:  # type: ignore[no-untyped-def]
    client = make_client(JACKAL_OIDC_CLIENT_SECRET=CLIENT_SECRET)
    raw = client.get("/auth/config").text
    assert json.loads(raw)["sso"]["exchange"] == "server"
    assert CLIENT_SECRET not in raw


def test_server_exchange_still_verifies_the_id_token(make_client, idp: Idp, operator: User) -> None:  # type: ignore[no-untyped-def]
    n = _nonce()
    endpoint = TokenEndpoint(lambda form: (200, {"id_token": idp.token(n, aud="other-app")}))
    resp = _code_sign_in(_server_client(make_client, endpoint), n)
    assert resp.status_code == 401 and _reason(resp) == "wrong_audience"


def test_redirect_uri_must_be_allowlisted(make_client, idp: Idp, operator: User) -> None:  # type: ignore[no-untyped-def]
    endpoint = TokenEndpoint(lambda form: (200, {}))
    resp = _code_sign_in(_server_client(make_client, endpoint), _nonce(), "https://evil.example/")
    assert resp.status_code == 400 and _reason(resp) == "redirect_uri_not_allowed"
    assert endpoint.calls == []  # never forwarded to the IdP


def test_idp_error_code_is_passed_through_but_not_its_text(make_client) -> None:  # type: ignore[no-untyped-def]
    endpoint = TokenEndpoint(
        lambda form: (400, {"error": "invalid_grant", "error_description": "code auth-code-123"})
    )
    resp = _code_sign_in(_server_client(make_client, endpoint), _nonce())
    assert resp.status_code == 401 and _reason(resp) == "idp_invalid_grant"
    assert "auth-code-123" not in resp.text


def test_server_exchange_off_without_a_secret(make_client) -> None:  # type: ignore[no-untyped-def]
    resp = _code_sign_in(make_client(), _nonce())
    assert resp.status_code == 503 and _reason(resp) == "server_exchange_not_configured"


def _google(make_client, idp: Idp, endpoint: TokenEndpoint, **env: str) -> TestClient:  # type: ignore[no-untyped-def]
    return _server_client(
        make_client,
        endpoint,
        JACKAL_OIDC_ISSUER="https://accounts.google.com",
        JACKAL_OIDC_HOSTED_DOMAIN="jackal.test",
        JACKAL_OIDC_ROLE_MAP="",
        **env,
    )


def test_google_workspace_sign_in_accepts_both_issuer_spellings(
    make_client, idp: Idp, operator: User
) -> None:  # type: ignore[no-untyped-def]
    for iss in ("https://accounts.google.com", "accounts.google.com"):
        n = _nonce()
        endpoint = TokenEndpoint(
            lambda form, n=n, iss=iss: (
                200,
                {"id_token": idp.token(n, iss=iss, hd="jackal.test", roles=None)},
            )
        )
        resp = _code_sign_in(_google(make_client, idp, endpoint), n)
        assert resp.status_code == 200, (iss, resp.text)
        assert resp.json()["user"]["role"] == "operator"  # pre-provisioned role kept


@pytest.mark.parametrize("hd", [None, "gmail.com", "other-company.test"])
def test_google_accounts_outside_the_workspace_domain_are_refused(
    make_client, idp: Idp, operator: User, hd: str | None
) -> None:  # type: ignore[no-untyped-def]
    n = _nonce()
    token = idp.token(n, iss="https://accounts.google.com", hd=hd, roles=None)
    endpoint = TokenEndpoint(lambda form: (200, {"id_token": token}))
    resp = _code_sign_in(_google(make_client, idp, endpoint), n)
    assert resp.status_code == 403 and _reason(resp) == "wrong_hosted_domain"


def test_boot_flags_google_without_a_domain_and_secret_without_token_url() -> None:
    google = _sso(env="prod", oidc_issuer="https://accounts.google.com", oidc_role_map="")
    assert _codes(google)["oidc_google_without_domain"] == "error"
    assert "oidc_google_without_domain" not in _codes(
        replace(google, oidc_hosted_domain="jackal.test")
    )
    no_url = _sso(oidc_client_secret=CLIENT_SECRET, oidc_token_url="")
    assert "oidc_token_url_unset" in _codes(no_url)
    weak = _sso(env="prod", oidc_client_secret="short", oidc_token_url=ISSUER + "/token")
    assert _codes(weak)["oidc_client_secret_weak"] == "error"


# --- step-up for SSO operators -----------------------------------------------------------------


@pytest.fixture
def sso_lead(session: Session) -> User:
    u = User(
        email="sso.lead@jackal.test",
        display_name="SSO Lead",
        hashed_password=SSO_ONLY_HASH,
        role=Role.lead,
    )
    session.add(u)
    session.commit()
    session.refresh(u)
    return u


def _step_up_action(client: TestClient, token: str, target: User) -> Any:
    return client.post(
        f"/auth/users/{target.id}/account-state",
        json={"active": False},
        headers={"Authorization": f"Bearer {token}"},
    )


@pytest.mark.parametrize(
    ("auth_time", "allowed"),
    [
        ("now", True),
        (None, False),  # IdP didn't say when it authenticated: a silent refresh can't step up
        ("hour_ago", False),  # a fresh Jackal token over an old IdP login is not a re-auth
        ("future", False),  # nonsense values are not trusted
    ],
)
def test_sso_step_up_needs_a_recent_idp_authentication(
    make_client, idp: Idp, sso_lead: User, operator: User, auth_time: str | None, allowed: bool
) -> None:  # type: ignore[no-untyped-def]
    client = make_client()
    now = int(time.time())
    value = {"now": now, "hour_ago": now - 3600, "future": now + 86_400, None: None}[auth_time]
    n = _nonce()
    token = idp.token(n, email=sso_lead.email, roles=["JackalLead"], auth_time=value)
    session_token = _sign_in(client, token, n).json()["access_token"]
    resp = _step_up_action(client, session_token, operator)
    if allowed:
        assert resp.status_code == 200, resp.text
    else:
        assert resp.status_code == 403 and _reason(resp) == "step_up_required"


def test_me_tells_the_ui_how_to_step_up(
    make_client, idp: Idp, sso_lead: User, operator: User
) -> None:  # type: ignore[no-untyped-def]
    client = make_client()
    for user, roles, expected in ((sso_lead, ["JackalLead"], False), (operator, None, True)):
        n = _nonce()
        token = idp.token(n, email=user.email, roles=roles or ["JackalOperator"])
        body = _sign_in(client, token, n).json()
        assert body["user"]["local_password"] is expected
