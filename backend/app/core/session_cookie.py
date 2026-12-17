"""Browser sessions in an HttpOnly cookie, with CSRF protection.

API clients (the CLI, CI, scripts) keep sending `Authorization: Bearer <jwt>`. The web UI instead
asks for a cookie session (`X-Jackal-Session: cookie` on sign-in), so the session token lives in
an HttpOnly cookie that page script — including any injected script — cannot read or exfiltrate.

A cookie is sent by the browser automatically, which reopens cross-site request forgery, so a
cookie-authenticated unsafe request (POST/PUT/PATCH/DELETE) must also carry `X-CSRF-Token`. The
expected value is an HMAC of the session token's `jti`, delivered in a second, script-readable
cookie (a *signed* double-submit): another site can neither read that cookie nor compute the HMAC
without the server key. Both cookies are `SameSite=Strict`; in production they are `Secure` and
use the `__Host-` prefix, which pins them to this exact origin with no Domain attribute.
"""

from __future__ import annotations

import hashlib
import hmac

from fastapi import Request, Response

from app.core.config import Settings

SESSION_MODE_HEADER = "X-Jackal-Session"
CSRF_HEADER = "X-CSRF-Token"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def session_cookie_name(settings: Settings) -> str:
    return "__Host-jackal_session" if settings.cookie_secure else "jackal_session"


def csrf_cookie_name(settings: Settings) -> str:
    return "__Host-jackal_csrf" if settings.cookie_secure else "jackal_csrf"


def csrf_for(jti: str, settings: Settings) -> str:
    return hmac.new(
        settings.jwt_secret.encode(), b"jackal-csrf|" + jti.encode(), hashlib.sha256
    ).hexdigest()


def wants_cookie(request: Request) -> bool:
    return request.headers.get(SESSION_MODE_HEADER, "").lower() == "cookie"


def set_session_cookies(response: Response, token: str, jti: str, settings: Settings) -> None:
    for name, value, httponly in (
        (session_cookie_name(settings), token, True),
        (csrf_cookie_name(settings), csrf_for(jti, settings), False),
    ):
        response.set_cookie(
            name,
            value,
            max_age=settings.jwt_ttl_minutes * 60,
            path="/",
            secure=settings.cookie_secure,
            httponly=httponly,
            samesite="strict",
        )


def clear_session_cookies(response: Response, settings: Settings) -> None:
    for name in (session_cookie_name(settings), csrf_cookie_name(settings)):
        response.delete_cookie(
            name, path="/", secure=settings.cookie_secure, httponly=True, samesite="strict"
        )


def csrf_ok(request: Request, jti: str, settings: Settings) -> bool:
    if request.method.upper() in SAFE_METHODS:
        return True
    sent = request.headers.get(CSRF_HEADER, "")
    return bool(sent) and hmac.compare_digest(sent, csrf_for(jti, settings))
