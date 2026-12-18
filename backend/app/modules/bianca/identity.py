"""Identity detections for the M8 chains — and an offline evaluator that runs them against the
synthetic log store.

The registry is the union of every file in `DETECTION_FILES`: `identity_detections.json` (the M8
identity set) and `identity_detections_extra.json` (supplementary mail/proxy detections cited by
the AiTM chain and the M9 detectability rubric). Ids must be unique across files.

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
from bisect import bisect_left
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from app.core.config import get_settings
from app.modules.bianca import sigma
from app.modules.bianca.catalog import SigmaRuleSpec

DETECTIONS_SCHEMA = "jackal.identity_detections.v1"
DETECTION_FILES = ("identity_detections.json", "identity_detections_extra.json")
SOURCE = f"fixtures/{DETECTION_FILES[0]}"


class SentinelSpec(BaseModel):
    """How a detection deploys as a Microsoft Sentinel scheduled analytics rule."""

    model_config = ConfigDict(extra="forbid")

    severity: Literal["Informational", "Low", "Medium", "High"]
    # Sentinel entity type -> the output column that carries it.
    entities: dict[Literal["Account", "IP"], str]
    # Override when the query has no ago() window of its own (ISO 8601 duration).
    query_period: str | None = None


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
    # Sigma v2 correlation: {"rules": [named base rules], "correlation": correlation doc}.
    sigma_correlation: dict[str, Any] | None = None
    response: str = ""
    sentinel: SentinelSpec | None = None
    source: str = SOURCE  # the fixture file this detection was loaded from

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


def parse(raw: dict[str, Any], source: str = SOURCE) -> DetectionSet:
    if raw.get("schema") != DETECTIONS_SCHEMA:
        raise IdentityDetectionError(
            f"expected schema {DETECTIONS_SCHEMA!r}, got {raw.get('schema')!r}"
        )
    detections = [{**d, "source": source} for d in raw.get("detections", [])]
    ds = DetectionSet(schema_=raw["schema"], note=raw.get("note", ""), detections=detections)
    _check_unique(ds.detections)
    return ds


def _check_unique(detections: list[IdentityDetection]) -> None:
    ids = [d.id for d in detections]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise IdentityDetectionError(f"duplicate detection id(s): {', '.join(dupes)}")


def detections_paths() -> list[Path]:
    fixtures = get_settings().fixtures_dir
    return [fixtures / name for name in DETECTION_FILES]


@lru_cache(maxsize=4)
def _load(paths: tuple[tuple[str, float], ...]) -> DetectionSet:
    """Merge the detection files into one registry. Keyed on (path, mtime) so edits reload."""
    sets = [
        parse(json.loads(Path(p).read_text(encoding="utf-8")), source=f"fixtures/{Path(p).name}")
        for p, _ in paths
    ]
    merged = [d for ds in sets for d in ds.detections]
    _check_unique(merged)
    return DetectionSet(schema_=DETECTIONS_SCHEMA, note=sets[0].note, detections=merged)


def load_detections(paths: list[Path] | None = None) -> DetectionSet:
    ps = paths or detections_paths()
    for p in ps:
        if not p.exists():
            raise IdentityDetectionError(f"identity detections not found at {p}")
    return _load(tuple((str(p), p.stat().st_mtime) for p in ps))


def sigma_yaml(d: IdentityDetection) -> str | None:
    """Serialize the detection's Sigma rule object to YAML and validate it (None if it has none)."""
    if d.sigma_rule is None:
        return None
    attack_id = (d.attack_ids or ["T0000"])[0]
    return sigma.render(
        d.sigma_rule, attack_id=attack_id, scope=f"identity:{d.id}", context={}, source=d.source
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
    """What the evaluators need besides the events: the hosting-ASN watchlist and the tunable
    thresholds. The defaults are the values the detections ship with; a real tenant tunes them
    (The Test Fire takes them per run), e.g. a larger org raises the spray threshold."""

    hosting_asns: frozenset[int]
    spray_users: int = 5
    spray_window_s: int = 15 * 60
    fatigue_prompts: int = 5
    fatigue_window_s: int = 10 * 60
    accept_min_denied: int = 3
    accept_window_s: int = 15 * 60
    reset_window_s: int = 60 * 60
    signin_window_s: int = 2 * 60 * 60
    replay_window_s: int = 30 * 60

    @classmethod
    def from_settings(cls) -> EvalContext:
        return cls(hosting_asns=frozenset(get_settings().hosting_asns))


Evaluator = Callable[[list[LogRecord], EvalContext], set[str]]


def _table(records: Iterable[LogRecord], name: str) -> list[LogRecord]:
    return [r for r in records if r.table == name]


def _ts(value: Any) -> datetime:
    return _parse_ts(str(value))


@lru_cache(maxsize=1 << 18)
def _parse_ts(value: str) -> datetime:
    # Cached: a real export repeats few distinct timestamps per second, and every evaluator
    # re-reads TimeGenerated, so parsing once per distinct string keeps a 250k-event run linear.
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _secs(r: LogRecord) -> float:
    return _ts(r.get("TimeGenerated")).timestamp()


def _token_replay(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    """Same (user, session) seen from >1 country within 30 minutes."""
    groups: dict[tuple[Any, Any], list[LogRecord]] = defaultdict(list)
    for r in _table(records, "AADNonInteractiveUserSignInLogs"):
        groups[(r.get("UserPrincipalName"), r.get("SessionId"))].append(r)
    fired: set[str] = set()
    for rows in groups.values():
        countries = {r.get("LocationDetails", "countryOrRegion") for r in rows}
        times = [_ts(r.get("TimeGenerated")) for r in rows]
        if len(countries) > 1 and (max(times) - min(times)).total_seconds() < ctx.replay_window_s:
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
_SENSITIVE_SCOPES = (
    "Mail.Read",
    "Mail.ReadWrite",
    "offline_access",
    "Files.ReadWrite.All",
    # Google Workspace OAuth scopes (as the Reports API logs them on token/authorize).
    "mail.google.com",
    "auth/gmail.",
    "auth/drive",
)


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


# Entra's names, plus "Reset user MFA methods", the Test Fire's name for an admin wiping a user's
# MFA factors in Okta or Google Workspace (the help-desk step in a Scattered Spider takeover).
_RESET_OPS = {"Reset user password", "Reset password (by admin)", "Reset user MFA methods"}
_REGISTER_OP = "User registered security info"


def _reset_then_register(
    records: list[LogRecord], ctx: EvalContext
) -> list[tuple[LogRecord, LogRecord]]:
    """(reset, registration) pairs: a user registers a new method within an hour of a reset."""
    audit = _table(records, "AuditLogs")
    resets_by_user: dict[Any, list[LogRecord]] = defaultdict(list)
    for r in audit:
        if r.get("OperationName") in _RESET_OPS:
            for t in r.get("TargetResources") or []:
                resets_by_user[t.get("userPrincipalName")].append(r)
    pairs = []
    for reg in (r for r in audit if r.get("OperationName") == _REGISTER_OP):
        user = reg.get("InitiatedBy", "user", "userPrincipalName")
        t_reg = _secs(reg)
        seen: set[str] = set()
        for reset in resets_by_user.get(user, ()):
            delta = t_reg - _secs(reset)
            if 0 <= delta <= ctx.reset_window_s and reset.key not in seen:
                seen.add(reset.key)
                pairs.append((reset, reg))
    return pairs


def _mfa_reset_register(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    return {
        key for pair in _reset_then_register(records, ctx) for key in (pair[0].key, pair[1].key)
    }


_PHONE_METHOD_HINTS = ("phone", "sms", "text message")


def _sim_swap(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    """SIM-swap account takeover: a phone/SMS auth method is registered on an account, then an
    SMS-satisfied sign-in succeeds from a never-seen IP within the window. The carrier SIM-swap is
    invisible to Entra; the identity-side tell is 'SMS OTP suddenly works from a new device/number'.
    """
    audit = _table(records, "AuditLogs")
    signins = _table(records, "SigninLogs")
    phone_regs: list[tuple[str, datetime, LogRecord]] = []
    for r in audit:
        if r.get("OperationName") != "User registered security info":
            continue
        for t in r.get("TargetResources") or []:
            label = f"{t.get('displayName') or ''} {t.get('modifiedProperties') or ''}".lower()
            if any(h in label for h in _PHONE_METHOD_HINTS):
                upn = t.get("userPrincipalName") or r.get(
                    "InitiatedBy", "user", "userPrincipalName"
                )
                if upn:
                    phone_regs.append((upn, _ts(r.get("TimeGenerated")), r))
    fired: set[str] = set()
    by_user = _by_user(signins)
    for upn, t_reg, reg in phone_regs:
        mine = by_user.get(upn, [])
        known = {s.get("IPAddress") for s in mine if _ts(s.get("TimeGenerated")) < t_reg}
        for s in mine:
            method = str((s.get("MfaDetail") or {}).get("authMethod") or "").lower()
            delta = (_ts(s.get("TimeGenerated")) - t_reg).total_seconds()
            if (
                0 <= delta <= ctx.signin_window_s
                and s.get("ResultType") in (0, None)
                and "sms" in method
                and s.get("IPAddress") not in known
            ):
                fired.add(s.key)
                fired.add(reg.key)  # the method registration is part of the same finding
    return fired


def _by_user(rows: list[LogRecord]) -> dict[Any, list[LogRecord]]:
    out: dict[Any, list[LogRecord]] = defaultdict(list)
    for r in rows:
        out[r.get("UserPrincipalName")].append(r)
    return out


def _signin_after_reset(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    """A successful sign-in from a never-seen IP within two hours of a reset-and-register."""
    by_user = _by_user(_table(records, "SigninLogs"))
    fired = set()
    for reset, reg in _reset_then_register(records, ctx):
        user = reg.get("InitiatedBy", "user", "userPrincipalName")
        t_reset, t_reg = _ts(reset.get("TimeGenerated")), _ts(reg.get("TimeGenerated"))
        mine = by_user.get(user, [])
        known = {s.get("IPAddress") for s in mine if _ts(s.get("TimeGenerated")) < t_reset}
        for s in mine:
            delta = (_ts(s.get("TimeGenerated")) - t_reg).total_seconds()
            if (
                0 <= delta <= ctx.signin_window_s
                and s.get("ResultType") in (0, None)
                and s.get("IPAddress") not in known
            ):
                fired.add(s.key)
    return fired


_WRONG_PASSWORD = 50126
_MFA_DENIED = 500121
_MOBILE_OS = {"iOS", "Android"}


def windows_meeting(
    rows: list[LogRecord], window_s: int, enough: Callable[[Counter[Any], int], bool], key: Any
) -> set[str]:
    """Keys of every row inside some time window that satisfies `enough`.

    Equivalent to: for each row (in time order), take it and every later row within `window_s`
    seconds; if that burst satisfies `enough`, every row in it fires. Done with two pointers and
    a running Counter of `key(row)`, so it is O(n) after the sort instead of O(n^2).
    """
    rows = sorted(rows, key=_secs)
    times = [_secs(r) for r in rows]
    fired: set[str] = set()
    counts: Counter[Any] = Counter()
    j = 0
    marked = 0  # rows[:marked] are already in `fired`
    for i in range(len(rows)):
        while j < len(rows) and times[j] - times[i] <= window_s:
            counts[key(rows[j])] += 1
            j += 1
        if enough(counts, j - i):
            for r in rows[max(i, marked) : j]:
                fired.add(r.key)
            marked = max(marked, j)
        k = key(rows[i])
        counts[k] -= 1
        if counts[k] == 0:
            del counts[k]
    return fired


def _password_spray(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    """One IP fails password sign-in for five or more distinct users within fifteen minutes."""
    by_ip: dict[Any, list[LogRecord]] = defaultdict(list)
    for r in _table(records, "SigninLogs"):
        if r.get("ResultType") == _WRONG_PASSWORD:
            by_ip[r.get("IPAddress")].append(r)
    fired: set[str] = set()
    for rows in by_ip.values():
        fired |= windows_meeting(
            rows,
            ctx.spray_window_s,
            lambda users, _n: len(users) >= ctx.spray_users,
            key=lambda r: r.get("UserPrincipalName"),
        )
    return fired


def _mfa_fatigue(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    """Five or more denied or unanswered MFA prompts for one user within ten minutes."""
    by_user: dict[Any, list[LogRecord]] = defaultdict(list)
    for r in _table(records, "SigninLogs"):
        if r.get("ResultType") == _MFA_DENIED:
            by_user[r.get("UserPrincipalName")].append(r)
    fired: set[str] = set()
    for rows in by_user.values():
        fired |= windows_meeting(
            rows,
            ctx.fatigue_window_s,
            lambda _users, n: n >= ctx.fatigue_prompts,
            key=lambda r: r.key,
        )
    return fired


def _mfa_fatigue_accept(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    """A success from the IP that caused 3+ denied prompts for the user in the prior 15 minutes."""
    signins = _table(records, "SigninLogs")
    denied: dict[tuple[Any, Any], list[float]] = defaultdict(list)
    for r in signins:
        if r.get("ResultType") == _MFA_DENIED:
            denied[(r.get("UserPrincipalName"), r.get("IPAddress"))].append(_secs(r))
    for series in denied.values():
        series.sort()
    fired = set()
    for ok in (r for r in signins if r.get("ResultType") == 0):
        times = denied.get((ok.get("UserPrincipalName"), ok.get("IPAddress")))
        if not times:
            continue
        t_ok = _secs(ok)
        # denied prompts with 0 < t_ok - t <= window, i.e. t in [t_ok - window, t_ok)
        n = bisect_left(times, t_ok) - bisect_left(times, t_ok - ctx.accept_window_s)
        if n >= ctx.accept_min_denied:
            fired.add(ok.key)
    return fired


def _quishing_mobile(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    """A managed-device user's first successful sign-in from an unmanaged iOS/Android browser."""
    signins = sorted(_table(records, "SigninLogs"), key=_secs)
    seen_managed: set[Any] = set()
    seen_mobile: set[Any] = set()
    fired = set()
    for r in signins:
        user = r.get("UserPrincipalName")
        if r.get("DeviceDetail", "isManaged") is True:
            seen_managed.add(user)
            continue
        mobile = r.get("DeviceDetail", "operatingSystem") in _MOBILE_OS
        if mobile and r.get("ResultType") == 0:
            if user in seen_managed and user not in seen_mobile:
                fired.add(r.key)
            seen_mobile.add(user)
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
    "det-mfa-reset-register": _mfa_reset_register,
    "det-signin-after-reset": _signin_after_reset,
    "det-sim-swap": _sim_swap,
    "det-password-spray": _password_spray,
    "det-mfa-fatigue": _mfa_fatigue,
    "det-mfa-fatigue-accept": _mfa_fatigue_accept,
    "det-quishing-mobile": _quishing_mobile,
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
