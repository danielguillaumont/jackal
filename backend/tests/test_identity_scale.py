"""The identity evaluators at a real tenant's volume, and proof the fast versions are exact.

A week of sign-ins for a mid-size tenant is easily 100k+ rows. The original evaluators were
O(n^2) (a 20k-event Test Fire took over a minute); the rewritten ones use sliding windows,
bisection and per-user indexes. These tests pin that (a) they return exactly what the naive
reference implementations return, on dense randomized logs built to collide, and (b) a 100k-event
Test Fire finishes in seconds.
"""

from __future__ import annotations

import json
import random
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from app.modules.bianca import identity, testfire
from app.modules.bianca.identity import EvalContext, LogRecord
from tests.identity_reference import REFERENCE

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)


def _random_logs(seed: int, n: int = 600) -> list[LogRecord]:
    """Few users, few IPs, a two-hour window: bursts, storms and reset chains collide often."""
    rng = random.Random(seed)
    users = [f"u{i}@corp.example" for i in range(8)]
    ips = [f"192.0.2.{i}" for i in range(4)]
    out: list[LogRecord] = []

    def at() -> str:
        return (T0 + timedelta(seconds=rng.randint(0, 7200))).isoformat()

    for i in range(n):
        kind = rng.random()
        if kind < 0.75:
            body: dict[str, Any] = {
                "TimeGenerated": at(),
                "UserPrincipalName": rng.choice(users),
                "IPAddress": rng.choice(ips),
                "ResultType": rng.choice([0, 0, 50126, 50126, 500121, 500121, None]),
                "DeviceDetail": {
                    "isManaged": rng.random() < 0.4,
                    "operatingSystem": rng.choice(["iOS", "Android", "Windows"]),
                },
            }
            if rng.random() < 0.3:
                body["MfaDetail"] = {"authMethod": rng.choice(["OneWaySMS", "PhoneApp"])}
            out.append(LogRecord(f"SigninLogs#{i}", "SigninLogs", body))
        elif kind < 0.85:
            body = {
                "TimeGenerated": at(),
                "UserPrincipalName": rng.choice(users),
                "SessionId": f"s{rng.randint(0, 5)}",
                "LocationDetails": {"countryOrRegion": rng.choice(["GB", "NL", "US"])},
            }
            out.append(
                LogRecord(
                    f"AADNonInteractiveUserSignInLogs#{i}", "AADNonInteractiveUserSignInLogs", body
                )
            )
        else:
            user = rng.choice(users)
            if rng.random() < 0.5:
                body = {
                    "TimeGenerated": at(),
                    "OperationName": rng.choice(sorted(identity._RESET_OPS)),
                    "InitiatedBy": {"user": {"userPrincipalName": "helpdesk@corp.example"}},
                    "TargetResources": [{"userPrincipalName": user}],
                }
            else:
                body = {
                    "TimeGenerated": at(),
                    "OperationName": identity._REGISTER_OP,
                    "InitiatedBy": {"user": {"userPrincipalName": user}},
                    "TargetResources": [
                        {"userPrincipalName": user, "displayName": rng.choice(["Phone", "App"])}
                    ],
                }
            out.append(LogRecord(f"AuditLogs#{i}", "AuditLogs", body))
    return out


@pytest.mark.parametrize("seed", range(12))
def test_fast_evaluators_match_the_reference(seed: int) -> None:
    records = _random_logs(seed)
    ctx = EvalContext(hosting_asns=frozenset(), spray_users=3, fatigue_prompts=3)
    for det, reference in REFERENCE.items():
        fast = identity.EVALUATORS[det](records, ctx)
        assert fast == reference(records, ctx), f"{det} seed={seed}"


def test_the_random_logs_actually_exercise_the_detections() -> None:
    """Guard against a vacuous equivalence test: most detections fire on the random logs."""
    records = _random_logs(0)
    ctx = EvalContext(hosting_asns=frozenset(), spray_users=3, fatigue_prompts=3)
    firing = {det for det in REFERENCE if identity.EVALUATORS[det](records, ctx)}
    assert len(firing) >= 6, firing


def test_a_100k_event_test_fire_runs_in_seconds() -> None:
    rng = random.Random(7)
    rows = []
    for i in range(100_000):
        rows.append(
            {
                "Type": "SigninLogs",
                "TimeGenerated": (T0 + timedelta(seconds=i * 6)).isoformat(),
                "UserPrincipalName": f"u{rng.randint(0, 4000)}@corp.example",
                "IPAddress": f"198.51.100.{rng.randint(1, 250)}",
                "ResultType": rng.choice([0, 0, 0, 0, 50126, 500121]),
                "AuthenticationProtocol": "none",
                "DeviceDetail": {"isManaged": rng.random() < 0.5, "operatingSystem": "Windows"},
            }
        )
    data = json.dumps(rows).encode()
    start = time.perf_counter()
    report = testfire.run(data)
    elapsed = time.perf_counter() - start
    assert report.events == 100_000
    assert elapsed < 30, f"100k events took {elapsed:.1f}s"
