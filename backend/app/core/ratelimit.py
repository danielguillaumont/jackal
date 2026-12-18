"""Login throttle shared across API replicas (SECURITY_REVIEW §1.5).

`POST /auth/login` verifies an Argon2id hash, which is deliberately expensive, so an unthrottled
route invites both credential stuffing and a CPU-exhaustion DoS. After N failures inside a window,
the attempted identity is locked out for a cooldown; a successful login clears the counter.

The counters live in the database (`loginthrottle`), so every replica of the API sees the same
state: spreading guesses across replicas buys an attacker nothing. Keys are SHA-256 digests of the
normalised identity, so the table never holds an email address. Time is wall-clock (`time.time`),
because a monotonic clock is per process and means nothing to another replica.

The lock is keyed by identity, which trades a possible victim-lockout nuisance for stuffing
resistance; the lockout window is short and configurable. Rate-limiting by source address belongs
at the edge (ingress or load balancer), which sees the real client address.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable

from sqlalchemy import delete
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, col, select

from app.core.config import Settings
from app.models.auth_state import LoginThrottleState


def throttle_key(identity: str) -> str:
    return hashlib.sha256(identity.strip().lower().encode()).hexdigest()


class LoginThrottle:
    def __init__(
        self, settings: Settings, session: Session, now_fn: Callable[[], float] = time.time
    ) -> None:
        self._max = settings.login_max_failures
        self._window = settings.login_window_seconds
        self._lockout = settings.login_lockout_seconds
        self._session = session
        self._now = now_fn

    def retry_after(self, identity: str) -> int:
        """Seconds the identity is locked for, or 0 if it may attempt a login now."""
        row = self._session.get(LoginThrottleState, throttle_key(identity))
        if row is None:
            return 0
        now = self._now()
        return max(1, int(row.locked_until - now)) if row.locked_until > now else 0

    def record_failure(self, identity: str) -> int:
        """Record a failed attempt; return the lockout seconds if this trips the limit, else 0."""
        key = throttle_key(identity)
        for _ in range(3):
            try:
                return self._record_failure(key)
            except IntegrityError:
                # Another replica inserted this key between our read and our insert: retry,
                # and this time the row exists and is locked for update.
                self._session.rollback()
        raise RuntimeError("login throttle: could not record a failed attempt")

    def _record_failure(self, key: str) -> int:
        now = self._now()
        self._prune(now)
        row = self._session.exec(
            select(LoginThrottleState).where(LoginThrottleState.key == key).with_for_update()
        ).first()
        if row is None:
            row = LoginThrottleState(key=key, failures=0, window_started=now)
        if now - row.window_started > self._window:
            row.failures, row.window_started = 0, now
        row.failures += 1
        tripped = row.failures >= self._max
        if tripped:
            row.failures, row.window_started = 0, now
            row.locked_until = now + self._lockout
        self._session.add(row)
        self._session.commit()
        return self._lockout if tripped else 0

    def record_success(self, identity: str) -> None:
        self._session.execute(
            delete(LoginThrottleState).where(col(LoginThrottleState.key) == throttle_key(identity))
        )
        self._session.commit()

    def _prune(self, now: float) -> None:
        """Drop rows whose window and lockout have both lapsed, so the table stays small."""
        self._session.execute(
            delete(LoginThrottleState).where(
                col(LoginThrottleState.window_started) < now - self._window,
                col(LoginThrottleState.locked_until) < now,
            )
        )
