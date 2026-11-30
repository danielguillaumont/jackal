"""Identity detections for the M8 chains (`fixtures/identity_detections.json`) — and an offline
evaluator that runs them against the synthetic log store.

The KQL in the fixture is the *production* query, displayed as-is. Locally, each detection's
intent is reproduced by a small Python evaluator over the in-memory events, so the demo fires
offline. Where a detection also ships a structured Sigma rule, a generic Sigma selection matcher
evaluates it too, and tests assert both agree. Time windows (`ago(1h)`) are not applied: the
synthetic events are a fixed timeline.

Evaluators never see fixture metadata (`_label`, `_detection_id`) — only the event body.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.core.config import get_settings
from app.modules.bianca import sigma
from app.modules.bianca.catalog import SigmaRuleSpec

DETECTIONS_SCHEMA = "jackal.identity_detections.v1"
SOURCE = "fixtures/identity_detections.json"


class IdentityDetection(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    summary: str
    data_source: str
    entra_id_protection_risk: list[str] = []
    kql: list[str]
    sigma_rule: SigmaRuleSpec | None = None
    sigma_note: str | None = None
    response: str = ""

    @property
    def kql_text(self) -> str:
        return "\n".join(self.kql)

    @property
    def attack_ids(self) -> list[str]:
        if not self.sigma_rule:
            return []
        out = []
        for tag in self.sigma_rule.tags:
            m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", tag.lower())
            if m:
                out.append(m.group(1).upper())
        return out


class DetectionSet(BaseModel):
    schema_: str
    note: str = ""
    detections: list[IdentityDetection]

    def by_id(self) -> dict[str, IdentityDetection]:
        return {d.id: d for d in self.detections}


class IdentityDetectionError(ValueError):
    pass


def parse(raw: dict[str, Any]) -> DetectionSet:
    if raw.get("schema") != DETECTIONS_SCHEMA:
        raise IdentityDetectionError(
            f"expected schema {DETECTIONS_SCHEMA!r}, got {raw.get('schema')!r}"
        )
    ds = DetectionSet(
        schema_=raw["schema"], note=raw.get("note", ""), detections=raw.get("detections", [])
    )
    ids = [d.id for d in ds.detections]
    if len(ids) != len(set(ids)):
        raise IdentityDetectionError("duplicate detection id")
    return ds


def detections_path() -> Path:
    return get_settings().fixtures_dir / "identity_detections.json"


@lru_cache(maxsize=4)
def _load(path: str, mtime: float) -> DetectionSet:
    return parse(json.loads(Path(path).read_text(encoding="utf-8")))


def load_detections(path: Path | None = None) -> DetectionSet:
    p = path or detections_path()
    if not p.exists():
        raise IdentityDetectionError(f"identity detections not found at {p}")
    return _load(str(p), p.stat().st_mtime)


def sigma_yaml(d: IdentityDetection) -> str | None:
    """Serialize the detection's Sigma rule object to YAML and validate it (None if it has none)."""
    if d.sigma_rule is None:
        return None
    attack_id = (d.attack_ids or ["T0000"])[0]
    return sigma.render(
        d.sigma_rule, attack_id=attack_id, scope=f"identity:{d.id}", context={}, source=SOURCE
    )


# --- the log records evaluators see -----------------------------------------


@dataclass(frozen=True)
class LogRecord:
    key: str
    table: str
    body: dict[str, Any]

    def get(self, *path: str) -> Any:
        cur: Any = self.body
        for p in path:
            if not isinstance(cur, dict):
                return None
            cur = cur.get(p)
        return cur


@dataclass(frozen=True)
class EvalContext:
    hosting_asns: frozenset[int]

    @classmethod
    def from_settings(cls) -> EvalContext:
        return cls(hosting_asns=frozenset(get_settings().hosting_asns))


Evaluator = Callable[[list[LogRecord], EvalContext], set[str]]


def _table(records: Iterable[LogRecord], name: str) -> list[LogRecord]:
    return [r for r in records if r.table == name]


def _ts(value: Any) -> datetime:
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def _token_replay(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    """Same (user, session) seen from >1 country within 30 minutes."""
    groups: dict[tuple[Any, Any], list[LogRecord]] = defaultdict(list)
    for r in _table(records, "AADNonInteractiveUserSignInLogs"):
        groups[(r.get("UserPrincipalName"), r.get("SessionId"))].append(r)
    fired: set[str] = set()
    for rows in groups.values():
        countries = {r.get("LocationDetails", "countryOrRegion") for r in rows}
        times = [_ts(r.get("TimeGenerated")) for r in rows]
        if len(countries) > 1 and (max(times) - min(times)).total_seconds() < 30 * 60:
            fired |= {r.key for r in rows}
    return fired


def _hosting_asn(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    return {
        r.key
        for r in _table(records, "AADNonInteractiveUserSignInLogs")
        if r.get("AutonomousSystemNumber") in ctx.hosting_asns
    }


def _missing_device_id(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    return {
        r.key
        for r in _table(records, "AADNonInteractiveUserSignInLogs")
        if not r.get("DeviceDetail", "deviceId")
    }


_RISK_TYPES = {"anomalousToken", "tokenIssuerAnomaly", "attackerinTheMiddle"}


def _anomalous_token(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    return {
        r.key for r in _table(records, "AADUserRiskEvents") if r.get("RiskEventType") in _RISK_TYPES
    }


def _device_code(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    return {
        r.key
        for r in _table(records, "SigninLogs")
        if r.get("AuthenticationProtocol") == "deviceCode"
    }


_CONSENT_OPS = {
    "Consent to application",
    "Add delegated permission grant",
    "Add OAuth2PermissionGrant",
}
_SENSITIVE_SCOPES = ("Mail.Read", "Mail.ReadWrite", "offline_access", "Files.ReadWrite.All")


def _consent(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    fired = set()
    for r in _table(records, "AuditLogs"):
        if r.get("OperationName") not in _CONSENT_OPS:
            continue
        props = " ".join(
            str(t.get("modifiedProperties", "")) for t in r.get("TargetResources") or []
        )
        if any(scope in props for scope in _SENSITIVE_SCOPES):
            fired.add(r.key)
    return fired


# KQL-intent evaluators, keyed by detection id. A detection without one is shown as
# "production query only" rather than guessed at.
EVALUATORS: dict[str, Evaluator] = {
    "det-token-replay": _token_replay,
    "det-hosting-asn": _hosting_asn,
    "det-missing-deviceid": _missing_device_id,
    "det-anomalous-token": _anomalous_token,
    "det-devicecode": _device_code,
    "det-consent": _consent,
}


def evaluate(
    detection_id: str, records: list[LogRecord], ctx: EvalContext | None = None
) -> set[str] | None:
    fn = EVALUATORS.get(detection_id)
    if fn is None:
        return None
    return fn(records, ctx or EvalContext.from_settings())


# --- generic Sigma selection matcher (cross-check) ---------------------------

SIGMA_SERVICE_TABLES = {
    "signinlogs": "SigninLogs",
    "auditlogs": "AuditLogs",
    "noninteractiveusersigninlogs": "AADNonInteractiveUserSignInLogs",
    "riskdetection": "AADUserRiskEvents",
}


class SigmaUnsupported(ValueError):
    pass


def _find(body: Any, field: str) -> list[Any]:
    """Values for a Sigma field: a top-level key, or the same key anywhere in nested objects."""
    if isinstance(body, dict):
        if field in body:
            return [body[field]]
        return [v for child in body.values() for v in _find(child, field)]
    if isinstance(body, list):
        return [v for child in body for v in _find(child, field)]
    return []


def _match_value(actual: Any, expected: Any, modifier: str | None) -> bool:
    if modifier is None:
        if isinstance(actual, str) and isinstance(expected, str):
            return actual.lower() == expected.lower()
        return bool(actual == expected)
    a = str(actual).lower()
    e = str(expected).lower()
    if modifier == "contains":
        return e in a
    if modifier == "startswith":
        return a.startswith(e)
    if modifier == "endswith":
        return a.endswith(e)
    raise SigmaUnsupported(f"modifier {modifier!r}")


def _match_selection(selection: dict[str, Any], body: dict[str, Any]) -> bool:
    for key, expected in selection.items():
        field, _, modifier = key.partition("|")
        values = _find(body, field)
        options = expected if isinstance(expected, list) else [expected]
        if not any(_match_value(v, o, modifier or None) for v in values for o in options):
            return False
    return True


def sigma_matches(rule: SigmaRuleSpec, record: LogRecord) -> bool:
    service = str(rule.logsource.get("service", "")).lower()
    table = SIGMA_SERVICE_TABLES.get(service)
    if table is not None and record.table != table:
        return False
    detection = dict(rule.detection)
    condition = str(detection.pop("condition", ""))
    detection.pop("timeframe", None)
    if "|" in condition:
        raise SigmaUnsupported("aggregation conditions")
    tokens = re.findall(r"\(|\)|\w+", condition)
    values = {name: _match_selection(sel, record.body) for name, sel in detection.items()}
    return _Condition(tokens, values).parse()


class _Condition:
    """Recursive-descent parser for Sigma conditions: names, and/or/not, parentheses."""

    def __init__(self, tokens: list[str], values: dict[str, bool]) -> None:
        self.tokens, self.values, self.pos = tokens, values, 0

    def parse(self) -> bool:
        result = self._or()
        if self.pos != len(self.tokens):
            raise SigmaUnsupported(f"trailing condition tokens {self.tokens[self.pos:]}")
        return result

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        tok = self._peek()
        if tok is None:
            raise SigmaUnsupported("unexpected end of condition")
        self.pos += 1
        return tok

    def _or(self) -> bool:
        left = self._and()
        while self._peek() == "or":
            self._take()
            right = self._and()
            left = left or right
        return left

    def _and(self) -> bool:
        left = self._not()
        while self._peek() == "and":
            self._take()
            right = self._not()
            left = left and right
        return left

    def _not(self) -> bool:
        tok = self._take()
        if tok == "not":
            return not self._not()
        if tok == "(":
            inner = self._or()
            if self._take() != ")":
                raise SigmaUnsupported("unbalanced parentheses")
            return inner
        if tok not in self.values:
            raise SigmaUnsupported(f"condition token {tok!r}")
        return self.values[tok]


def sigma_fired(rule: SigmaRuleSpec, records: list[LogRecord]) -> set[str]:
    return {r.key for r in records if sigma_matches(rule, r)}
