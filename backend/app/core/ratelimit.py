"""In-process login throttle (SECURITY_REVIEW §1.5).

`POST /auth/login` had no throttle: unlimited credential-stuffing, and — because Argon2id
verification is deliberately expensive — a CPU-exhaustion DoS. This is a dependency-free,
per-process throttle keyed by the attempted identity: after N failures in a window, that identity
is locked out for a cooldown. A successful login clears the counter.

One instance lives on `app.state` (so each app — and so each test — is isolated). It is not a
distributed limiter; a multi-replica deployment should also rate-limit at the edge (roadmap). The
lock is keyed by identity, which trades a possible victim-lockout nuisance for stuffing resistance;
the lockout window is short and configurable, and an IP dimension is on the roadmap.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict
from collections.abc import Callable

from app.core.config import Settings


class LoginThrottle:
    def __init__(self, settings: Settings, now_fn: Callable[[], float] = time.monotonic) -> None:
        self._max = settings.login_max_failures
        self._window = settings.login_window_seconds
        self._lockout = settings.login_lockout_seconds
        self._now = now_fn
        self._lock = threading.Lock()
        self._failures: dict[str, list[float]] = defaultdict(list)
        self._locked_until: dict[str, float] = {}

    def _prune(self, key: str, now: float) -> None:
        cutoff = now - self._window
        self._failures[key] = [t for t in self._failures[key] if t >= cutoff]

    def retry_after(self, key: str) -> int:
        """Seconds the identity is locked for, or 0 if it may attempt a login now."""
        with self._lock:
            now = self._now()
            until = self._locked_until.get(key, 0.0)
            return max(0, int(until - now)) if until > now else 0

    def record_failure(self, key: str) -> int:
        """Record a failed attempt; return the lockout seconds if this trips the limit, else 0."""
        with self._lock:
            now = self._now()
            self._prune(key, now)
            self._failures[key].append(now)
            if len(self._failures[key]) >= self._max:
                self._locked_until[key] = now + self._lockout
                self._failures[key].clear()
                return self._lockout
            return 0

    def record_success(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
            self._locked_until.pop(key, None)
