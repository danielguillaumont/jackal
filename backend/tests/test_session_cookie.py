"""Browser sessions: HttpOnly cookie + signed double-submit CSRF token.

The web UI's session token lives where page script can't read it; a cookie-authenticated unsafe
request without the matching CSRF header is refused; API clients keep using bearer tokens.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.conftest import Users

COOKIE_MODE = {"X-Jackal-Session": "cookie"}


def _cookie_login(client: TestClient, who: str = "operator") -> Any:
    return client.post(
        "/auth/login",
        json={"email": f"{who}@jackal.test", "password": "password"},
        headers=COOKIE_MODE,
    )


def _set_cookies(resp: Any) -> dict[str, str]:
    return {h.split("=", 1)[0]: h for h in resp.headers.get_list("set-cookie")}


def _csrf(client: TestClient) -> dict[str, str]:
    return {"X-CSRF-Token": client.cookies["jackal_csrf"]}


def test_cookie_sign_in_keeps_the_token_out_of_page_script(
    client: TestClient, users: Users
) -> None:
    resp = _cookie_login(client)
    assert resp.status_code == 200
    body = resp.json()
    assert body["access_token"] is None and body["token_type"] == "cookie"
    cookies = _set_cookies(resp)
    session = cookies["jackal_session"].lower()
    assert "httponly" in session and "samesite=strict" in session and "path=/" in session
    csrf = cookies["jackal_csrf"].lower()
    assert "httponly" not in csrf  # the UI must read this one to echo it back


def test_cookie_session_authenticates_reads(client: TestClient, users: Users) -> None:
    _cookie_login(client)
    me = client.get("/auth/me")
    assert me.status_code == 200 and me.json()["email"] == "operator@jackal.test"


@pytest.mark.parametrize("header", [None, "", "0" * 64])
def test_unsafe_cookie_request_without_valid_csrf_is_refused(
    client: TestClient, users: Users, header: str | None
) -> None:
    _cookie_login(client)
    headers = {} if header is None else {"X-CSRF-Token": header}
    resp = client.post("/auth/logout", headers=headers)
    assert resp.status_code == 403 and resp.json()["detail"]["reason"] == "csrf_failed"
    assert client.get("/auth/me").status_code == 200  # nothing happened


def test_unsafe_cookie_request_with_csrf_succeeds_and_logout_clears(
    client: TestClient, users: Users
) -> None:
    _cookie_login(client)
    stale = client.cookies["jackal_session"]
    resp = client.post("/auth/logout", headers=_csrf(client))
    assert resp.status_code == 200
    cleared = _set_cookies(resp)
    assert (
        'jackal_session=""' in cleared["jackal_session"]
        or "max-age=0" in cleared["jackal_session"].lower()
    )
    # And the old token is revoked server-side, so a copied cookie is dead too.
    client.cookies.clear()
    client.cookies.set("jackal_session", stale)
    assert client.get("/auth/me").status_code == 401


def test_csrf_token_is_bound_to_its_own_session(client: TestClient, users: Users) -> None:
    _cookie_login(client, "lead")
    lead_csrf = client.cookies["jackal_csrf"]
    client.cookies.clear()
    _cookie_login(client, "operator")
    resp = client.post("/auth/logout", headers={"X-CSRF-Token": lead_csrf})
    assert resp.status_code == 403


def test_bearer_clients_need_no_csrf(client: TestClient, users: Users) -> None:
    resp = client.post(
        "/auth/login", json={"email": "operator@jackal.test", "password": "password"}
    )
    token = resp.json()["access_token"]
    assert token and resp.headers.get("set-cookie") is None
    out = client.post("/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert out.status_code == 200


def test_step_up_works_on_a_fresh_cookie_session(client: TestClient, users: Users) -> None:
    _cookie_login(client, "lead")
    assert users.observer.id is not None
    resp = client.post(
        f"/auth/users/{users.observer.id}/account-state",
        json={"active": False},
        headers=_csrf(client),
    )
    assert resp.status_code == 200 and resp.json()["is_active"] is False


def test_production_cookies_are_secure_and_host_prefixed(
    monkeypatch: pytest.MonkeyPatch, engine, users: Users  # type: ignore[no-untyped-def]
) -> None:
    from collections.abc import Iterator

    from sqlmodel import Session

    from app.core.db import get_session
    from app.main import create_app

    monkeypatch.setenv("JACKAL_COOKIE_SECURE", "on")
    app = create_app()

    def _session() -> Iterator[Session]:
        with Session(engine) as s:
            yield s

    app.dependency_overrides[get_session] = _session
    with TestClient(app, base_url="https://testserver") as c:
        resp = _cookie_login(c)
        cookies = _set_cookies(resp)
        assert set(cookies) == {"__Host-jackal_session", "__Host-jackal_csrf"}
        for header in cookies.values():
            assert "secure" in header.lower() and "domain=" not in header.lower()
        me = c.get("/auth/me")
        assert me.status_code == 200
