"""The Test Fire — run Jackal's identity detections on a client's *real* exported logs.

Everything else in Bianca evaluates detections on `fixtures/synthetic_signin_events.json`, events
written to trigger those same detections. That proves the detections agree with their fixtures,
not that they would catch anything in a real tenant. The Test Fire closes that gap: a defender
exports their own Entra ID logs, hands them to Jackal, and gets back

* **findings** — which detections fire on the real events, with the evidence rows, users and IPs;
* **telemetry readiness** — per detection, whether the logs even carry what it needs
  (``ready`` / ``degraded`` / ``blind``), and exactly which table or field is missing. "You are
  not collecting non-interactive sign-ins, so token replay is invisible" is the most common real
  finding of an identity purple-team exercise;
* **noise** — on a window the client knows to be clean (``baseline=True``), every fire is a false
  positive, reported per detection and per day, so thresholds can be tuned before go-live.

Accepted exports (auto-detected, or forced with ``table``):

* Microsoft Graph JSON — ``/auditLogs/signIns``, ``/auditLogs/directoryAudits``,
  ``/identityProtection/riskDetections`` (a ``{"value": [...]}`` page, a bare list, or NDJSON).
  Graph sign-ins with ``isInteractive: false`` (or ``signInEventTypes`` naming a non-interactive
  type) go to the non-interactive table.
* Log Analytics / Sentinel exports — JSON, NDJSON or CSV rows with ``TimeGenerated``; dynamic
  columns serialized as JSON strings are parsed back; the ``Type`` column names the table.
* The Entra admin center sign-in CSV download (column headers like ``Date (UTC)``, ``Username``,
  ``IP address``, ``Sign-in error code``).

Raw logs are processed in memory and never stored. The caller gets the full report; Jackal keeps
only a summary (counts per detection and table) plus the SHA-256 of the input, and audits the run.
This module is defensive: it reads logs the client exported and touches no target.
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.modules.bianca import identity, testfire_idp
from app.modules.bianca.identity import EvalContext, LogRecord
from app.modules.killchain.logstore import LOG_TABLES

MAX_EVENTS = 250_000
EVIDENCE_ROWS = 10

Readiness = Literal["ready", "degraded", "blind"]
Table = Literal["SigninLogs", "AADNonInteractiveUserSignInLogs", "AuditLogs", "AADUserRiskEvents"]


class TestFireError(ValueError):
    """The input could not be read as any supported log export."""

    __test__ = False  # not a pytest class


# --- what each detection needs from the logs --------------------------------


@dataclass(frozen=True)
class Requirement:
    table: str
    fields: tuple[str, ...]  # dotted paths into the event body


# Derived from the evaluators in identity.py: the fields each one reads. A detection is blind if a
# required table is absent, degraded if a required field is missing from most of its rows.
REQUIREMENTS: dict[str, tuple[Requirement, ...]] = {
    "det-token-replay": (
        Requirement(
            "AADNonInteractiveUserSignInLogs",
            ("UserPrincipalName", "SessionId", "LocationDetails.countryOrRegion", "TimeGenerated"),
        ),
    ),
    "det-hosting-asn": (
        Requirement("AADNonInteractiveUserSignInLogs", ("AutonomousSystemNumber",)),
    ),
    "det-missing-deviceid": (
        Requirement("AADNonInteractiveUserSignInLogs", ("DeviceDetail.deviceId",)),
    ),
    "det-anomalous-token": (Requirement("AADUserRiskEvents", ("RiskEventType",)),),
    "det-devicecode": (Requirement("SigninLogs", ("AuthenticationProtocol",)),),
    "det-consent": (Requirement("AuditLogs", ("OperationName", "TargetResources")),),
    "det-mfa-reset-register": (
        Requirement("AuditLogs", ("OperationName", "InitiatedBy", "TargetResources")),
    ),
    "det-signin-after-reset": (
        Requirement("AuditLogs", ("OperationName", "InitiatedBy", "TargetResources")),
        Requirement("SigninLogs", ("UserPrincipalName", "IPAddress", "ResultType")),
    ),
    "det-sim-swap": (
        Requirement("AuditLogs", ("OperationName", "TargetResources")),
        Requirement("SigninLogs", ("UserPrincipalName", "IPAddress", "MfaDetail.authMethod")),
    ),
    "det-password-spray": (
        Requirement("SigninLogs", ("UserPrincipalName", "IPAddress", "ResultType")),
    ),
    "det-mfa-fatigue": (Requirement("SigninLogs", ("UserPrincipalName", "ResultType")),),
    "det-mfa-fatigue-accept": (
        Requirement("SigninLogs", ("UserPrincipalName", "IPAddress", "ResultType")),
    ),
    "det-quishing-mobile": (
        Requirement(
            "SigninLogs",
            ("UserPrincipalName", "DeviceDetail.isManaged", "DeviceDetail.operatingSystem"),
        ),
    ),
}

# A field carried by fewer than this share of a table's rows is reported as partial.
FIELD_COVERAGE_FLOOR = 0.5


# --- tuning -----------------------------------------------------------------


class Tuning(BaseModel):
    """Per-run thresholds. Defaults are the values the detections ship with."""

    spray_users: int = Field(default=5, ge=2, le=10_000)
    spray_window_minutes: int = Field(default=15, ge=1, le=24 * 60)
    fatigue_prompts: int = Field(default=5, ge=2, le=1000)
    fatigue_window_minutes: int = Field(default=10, ge=1, le=24 * 60)
    hosting_asns: list[int] = Field(default_factory=list, max_length=1000)
    trusted_networks: list[str] = Field(default_factory=list, max_length=1000)

    def context(self, base: EvalContext) -> EvalContext:
        return replace(
            base,
            hosting_asns=frozenset(self.hosting_asns) if self.hosting_asns else base.hosting_asns,
            spray_users=self.spray_users,
            spray_window_s=self.spray_window_minutes * 60,
            fatigue_prompts=self.fatigue_prompts,
            fatigue_window_s=self.fatigue_window_minutes * 60,
        )

    def networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        out = []
        for raw in self.trusted_networks:
            try:
                out.append(ipaddress.ip_network(raw.strip(), strict=False))
            except ValueError as exc:
                raise TestFireError(f"trusted network {raw!r} is not an IP or CIDR") from exc
        return out


# --- the report -------------------------------------------------------------


class Evidence(BaseModel):
    key: str
    table: str
    time: str | None
    user: str | None
    ip: str | None
    detail: str


class DetectionResult(BaseModel):
    id: str
    name: str
    attack_ids: list[str]
    readiness: Readiness
    missing: list[str]  # what makes it blind or degraded
    partial: list[str]  # fields only some rows carry (often natural; worth a check)
    fired_rows: int
    suppressed_rows: int  # fired rows dropped because they came from a trusted network
    users: list[str]
    ips: list[str]
    first_seen: str | None
    last_seen: str | None
    false_positives_per_day: float | None  # only on a baseline run
    # The exported Sigma rule (single-event or v2 correlation) run on the same events: its hit
    # count, and whether it hits exactly the rows Jackal's evaluator does. None: no Sigma rule.
    sigma_rows: int | None = None
    sigma_agrees: bool | None = None
    evidence: list[Evidence]
    response: str


class TableStat(BaseModel):
    table: str
    rows: int
    first_seen: str | None
    last_seen: str | None


class TestFireReport(BaseModel):
    __test__ = False

    input_sha256: str
    input_bytes: int
    formats: list[str]
    baseline: bool
    tables: list[TableStat]
    events: int
    skipped_rows: int
    ignored_events: int = 0  # recognised provider events no detection uses
    span_days: float | None
    tuning: Tuning
    summary: dict[str, int]  # ready / degraded / blind / firing
    detections: list[DetectionResult]


# --- parsing ----------------------------------------------------------------


@dataclass
class Parsed:
    records: list[LogRecord] = field(default_factory=list)
    formats: set[str] = field(default_factory=set)
    skipped: int = 0
    ignored: int = 0


def _maybe_json(value: Any) -> Any:
    """Log Analytics serializes dynamic columns as JSON strings; parse them back."""
    if isinstance(value, str):
        v = value.strip()
        if v[:1] in "{[" and v[-1:] in "}]":
            try:
                return json.loads(v)
            except ValueError:
                return value
    return value


def _int_or(value: Any) -> Any:
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value


def _bool_or(value: Any) -> Any:
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return value.strip().lower() == "true"
    return value


def _norm_key(k: str) -> str:
    return "".join(ch for ch in k.lower() if ch.isalnum())


# Entra admin center CSV download → Sentinel-shaped body. Keys are normalized header names.
PORTAL_COLUMNS: dict[str, str] = {
    "dateutc": "TimeGenerated",
    "date": "TimeGenerated",
    "username": "UserPrincipalName",
    "userprincipalname": "UserPrincipalName",
    "ipaddress": "IPAddress",
    "signinerrorcode": "ResultType",
    "authenticationprotocol": "AuthenticationProtocol",
    "sessionid": "SessionId",
    "correlationid": "CorrelationId",
    "autonomoussystemnumber": "AutonomousSystemNumber",
    "multifactorauthenticationauthmethod": "MfaDetail.authMethod",
    "deviceid": "DeviceDetail.deviceId",
    "operatingsystem": "DeviceDetail.operatingSystem",
    "browser": "DeviceDetail.browser",
    "managed": "DeviceDetail.isManaged",
    "compliant": "DeviceDetail.isCompliant",
    "location": "LocationDetails.raw",
    "application": "AppDisplayName",
    "useragent": "UserAgent",
    "incomingtokentype": "IncomingTokenType",
}


def _set_path(body: dict[str, Any], dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    cur = body
    for p in parts[:-1]:
        cur = cur.setdefault(p, {})
    cur[parts[-1]] = value


def _portal_row(row: dict[str, Any]) -> dict[str, Any]:
    body: dict[str, Any] = {}
    for k, v in row.items():
        if k is None or v in (None, ""):
            continue
        target = PORTAL_COLUMNS.get(_norm_key(k))
        if target:
            _set_path(body, target, v)
    loc = body.get("LocationDetails", {}).pop("raw", None) if "LocationDetails" in body else None
    if isinstance(loc, str) and loc:
        # "City, State, CC" — the country is the last part.
        body.setdefault("LocationDetails", {})["countryOrRegion"] = loc.split(",")[-1].strip()
    if "SessionId" not in body and "CorrelationId" in body:
        body["SessionId"] = body["CorrelationId"]
    for k in ("ResultType", "AutonomousSystemNumber"):
        if k in body:
            body[k] = _int_or(body[k])
    dev = body.get("DeviceDetail")
    if isinstance(dev, dict):
        for k in ("isManaged", "isCompliant"):
            if k in dev:
                dev[k] = _bool_or(dev[k])
    return body


_GRAPH_NONINTERACTIVE = {"nonInteractiveUser", "nonInteractive"}


def _graph_signin(item: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    status = item.get("status") or {}
    dev = item.get("deviceDetail") or {}
    loc = item.get("location") or {}
    mfa = item.get("mfaDetail") or {}
    body = {
        "TimeGenerated": item.get("createdDateTime"),
        "UserPrincipalName": item.get("userPrincipalName"),
        "IPAddress": item.get("ipAddress"),
        "ResultType": _int_or(status.get("errorCode")),
        "AuthenticationProtocol": item.get("authenticationProtocol"),
        # v1.0 has no session id; beta does. Fall back to the correlation id, which groups a
        # sign-in flow but not a whole session (readiness reports this as degraded).
        "SessionId": item.get("sessionId") or item.get("correlationId"),
        "AutonomousSystemNumber": _int_or(item.get("autonomousSystemNumber")),
        "AppDisplayName": item.get("appDisplayName"),
        "UserAgent": item.get("userAgent"),
        "LocationDetails": {"countryOrRegion": loc.get("countryOrRegion"), "city": loc.get("city")},
        "DeviceDetail": {
            "deviceId": dev.get("deviceId"),
            "operatingSystem": dev.get("operatingSystem"),
            "browser": dev.get("browser"),
            "isManaged": dev.get("isManaged"),
            "isCompliant": dev.get("isCompliant"),
        },
    }
    if not mfa:
        # beta exposes authenticationDetails instead: take the first method that succeeded.
        for step in item.get("authenticationDetails") or []:
            if (
                isinstance(step, dict)
                and step.get("succeeded")
                and step.get("authenticationMethod")
            ):
                mfa = {"authMethod": step["authenticationMethod"]}
                break
    if mfa:
        body["MfaDetail"] = {
            "authMethod": mfa.get("authMethod"),
            "authDetail": mfa.get("authDetail"),
        }
    types = set(item.get("signInEventTypes") or [])
    non_interactive = item.get("isInteractive") is False or bool(types & _GRAPH_NONINTERACTIVE)
    table = "AADNonInteractiveUserSignInLogs" if non_interactive else "SigninLogs"
    return table, body


def _graph_audit(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "TimeGenerated": item.get("activityDateTime"),
        "OperationName": item.get("activityDisplayName"),
        "Category": item.get("category"),
        "Result": item.get("result"),
        "InitiatedBy": item.get("initiatedBy") or {},
        "TargetResources": item.get("targetResources") or [],
    }


def _graph_risk(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "TimeGenerated": item.get("detectedDateTime") or item.get("activityDateTime"),
        "RiskEventType": item.get("riskEventType"),
        "RiskLevel": item.get("riskLevel"),
        "UserPrincipalName": item.get("userPrincipalName"),
        "IpAddress": item.get("ipAddress"),
    }


def _sentinel_body(row: dict[str, Any]) -> dict[str, Any]:
    # An empty CSV cell is a null in Log Analytics, not an empty string.
    body = {k: _maybe_json(v) for k, v in row.items() if k and not k.startswith("_") and v != ""}
    # Log Analytics CSV exports suffix the time column: "TimeGenerated [UTC]".
    for k in list(body):
        if k.startswith("TimeGenerated") and k != "TimeGenerated":
            body.setdefault("TimeGenerated", body.pop(k))
    for k in ("ResultType", "AutonomousSystemNumber"):
        if k in body:
            body[k] = _int_or(body[k])
    dev = body.get("DeviceDetail")
    if isinstance(dev, dict):
        for k in ("isManaged", "isCompliant"):
            if k in dev:
                dev[k] = _bool_or(dev[k])
    return body


def _classify_sentinel(body: dict[str, Any], hint: str | None) -> str | None:
    t = body.pop("Type", None)
    if hint:
        return hint
    if t in LOG_TABLES:
        return str(t)
    if "RiskEventType" in body:
        return "AADUserRiskEvents"
    if "OperationName" in body and ("TargetResources" in body or "InitiatedBy" in body):
        return "AuditLogs"
    if "UserPrincipalName" in body or "IPAddress" in body:
        return "SigninLogs"
    return None


def _classify_item(
    item: dict[str, Any], hint: str | None, parsed: Parsed
) -> list[tuple[str, dict[str, Any]]] | None:
    """One exported row → its (table, Sentinel-shaped body) records, or None if unrecognised.

    A row maps to one record, except a Google Workspace activity, which can hold several events,
    and an Okta / Google event the detections have no use for, which maps to none."""
    if testfire_idp.is_okta(item):
        parsed.formats.add("okta:systemlog")
        return testfire_idp.okta_rows(item)
    if testfire_idp.is_google(item):
        parsed.formats.add(f"google:{item['id'].get('applicationName')}")
        return testfire_idp.google_rows(item)
    one = _classify_one(item, hint, parsed)
    return [one] if one else None


def _classify_one(
    item: dict[str, Any], hint: str | None, parsed: Parsed
) -> tuple[str, dict[str, Any]] | None:
    if "createdDateTime" in item and ("userPrincipalName" in item or "ipAddress" in item):
        parsed.formats.add("graph:signIns")
        table, body = _graph_signin(item)
        if hint in ("SigninLogs", "AADNonInteractiveUserSignInLogs"):
            table = hint
        return table, body
    if "activityDisplayName" in item and "activityDateTime" in item:
        parsed.formats.add("graph:directoryAudits")
        return "AuditLogs", _graph_audit(item)
    if "riskEventType" in item:
        parsed.formats.add("graph:riskDetections")
        return "AADUserRiskEvents", _graph_risk(item)
    if any(k.startswith("TimeGenerated") for k in item):
        parsed.formats.add("sentinel")
        body = _sentinel_body(item)
        found = _classify_sentinel(body, hint)
        return (found, body) if found else None
    if any(_norm_key(k) in ("dateutc", "date") for k in item) and any(
        _norm_key(k) in ("username", "ipaddress") for k in item
    ):
        parsed.formats.add("entra-portal-csv")
        return hint or "SigninLogs", _portal_row(item)
    return None


MAX_EXPORTS = 20


def _rows_from_doc(doc: Any, parsed: Parsed, depth: int = 0) -> list[Any]:
    if isinstance(doc, list):
        return doc
    if not isinstance(doc, dict):
        return [doc]
    exports = doc.get("exports")
    if isinstance(exports, list) and depth == 0:
        # Several exports in one upload, e.g. sign-ins + audit logs + risk detections. Each item
        # is a parsed JSON export or the text of one (CSV / NDJSON / JSON).
        if len(exports) > MAX_EXPORTS:
            raise TestFireError(f"at most {MAX_EXPORTS} exports per run")
        rows: list[Any] = []
        for item in exports:
            if isinstance(item, str):
                rows.extend(_rows_from_text(item, parsed, depth + 1))
            else:
                rows.extend(_rows_from_doc(item, parsed, depth + 1))
        return rows
    if isinstance(doc.get("value"), list):  # Microsoft Graph page
        return list(doc["value"])
    if isinstance(doc.get("items"), list):  # Google Admin SDK Reports page
        return list(doc["items"])
    tables = [t for t in LOG_TABLES if isinstance(doc.get(t), list)]
    if tables:  # {"SigninLogs": [...], "AuditLogs": [...]} — Jackal's own shape
        return [{**row, "Type": t} for t in tables for row in doc[t]]
    return [doc]


def _rows_from_text(text: str, parsed: Parsed, depth: int = 0) -> list[Any]:
    stripped = text.lstrip("\ufeff").strip()
    if not stripped:
        raise TestFireError("the upload is empty")
    if stripped[0] in "[{":
        try:
            doc = json.loads(stripped)
        except ValueError:
            doc = None
        if doc is not None:
            return _rows_from_doc(doc, parsed, depth)
        # NDJSON: one JSON object per line.
        rows = []
        for line in stripped.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except ValueError as exc:
                raise TestFireError("not valid JSON, a JSON array, or NDJSON") from exc
        parsed.formats.add("ndjson")
        return rows
    reader = csv.DictReader(io.StringIO(stripped))
    if not reader.fieldnames or len(reader.fieldnames) < 2:
        raise TestFireError("not JSON, NDJSON or a CSV with a header row")
    parsed.formats.add("csv")
    return list(reader)


def parse_logs(data: bytes, table_hint: str | None = None) -> Parsed:
    if table_hint is not None and table_hint not in LOG_TABLES:
        raise TestFireError(f"table must be one of {', '.join(LOG_TABLES)}")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = data.decode("utf-16")
        except UnicodeDecodeError as exc:
            raise TestFireError("the upload is not UTF-8 or UTF-16 text") from exc
    parsed = Parsed()
    counters: Counter[str] = Counter()
    for row in _rows_from_text(text, parsed):
        if not isinstance(row, dict):
            parsed.skipped += 1
            continue
        hits = _classify_item(row, table_hint, parsed)
        if hits is None:
            parsed.skipped += 1
            continue
        if not hits:
            parsed.ignored += 1  # a recognised event the detections have no use for
            continue
        for table, body in hits:
            try:
                identity._ts(body.get("TimeGenerated"))
            except (TypeError, ValueError):
                parsed.skipped += 1
                continue
            key = f"{table}#{counters[table]}"
            parsed.records.append(LogRecord(key=key, table=table, body=body))
            counters[table] += 1
        if len(parsed.records) > MAX_EVENTS:
            raise TestFireError(f"more than {MAX_EVENTS} events; split the export")
    if not parsed.records:
        raise TestFireError(
            "no sign-in, audit or risk events recognised — export from Graph, Log Analytics / "
            "Sentinel, the Entra sign-in log download, the Okta System Log or Google Workspace "
            "Reports"
        )
    return parsed


# --- readiness --------------------------------------------------------------


def _path_value(body: dict[str, Any], dotted: str) -> Any:
    cur: Any = body
    for p in dotted.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(p)
    return cur


def _present(value: Any) -> bool:
    return value not in (None, "", {}, [])


def readiness(
    detection_id: str, by_table: dict[str, list[LogRecord]], *, hosting_asns_set: bool = True
) -> tuple[Readiness, list[str], list[str]]:
    """(state, missing, partial). A required table that is absent makes the detection blind; a
    required field that no row carries makes it degraded. A field carried by only some rows is
    reported as partial, not degraded: many fields are naturally sparse (MfaDetail is only set
    on MFA sign-ins), so a low share is a prompt to check, not proof of a collection gap."""
    missing: list[str] = []
    partial: list[str] = []
    if detection_id == "det-hosting-asn" and not hosting_asns_set:
        missing.append("hosting-ASN watchlist not set (tuning.hosting_asns)")
    blind = False
    for req in REQUIREMENTS.get(detection_id, ()):
        rows = by_table.get(req.table, [])
        if not rows:
            missing.append(f"{req.table} (table not in the export)")
            blind = True
            continue
        for f in req.fields:
            if f == "DeviceDetail.deviceId":
                # The evaluator fires on an EMPTY deviceId, so the key must be logged at all:
                # Entra logs it (empty for unregistered devices); Okta only with FastPass.
                share = sum(
                    1
                    for r in rows
                    if isinstance(r.body.get("DeviceDetail"), dict)
                    and "deviceId" in r.body["DeviceDetail"]
                )
            else:
                share = sum(1 for r in rows if _present(_path_value(r.body, f)))
            ratio = share / len(rows)
            if share == 0:
                missing.append(f"{req.table}.{f} (in no row)")
            elif ratio < FIELD_COVERAGE_FLOOR:
                partial.append(f"{req.table}.{f} ({ratio:.0%} of rows)")
    if blind:
        return "blind", missing, partial
    return ("degraded" if missing else "ready"), missing, partial


# --- the run ----------------------------------------------------------------


def technique_map() -> dict[str, list[str]]:
    """ATT&CK ids per detection: the Sigma tags plus every chain stage that cites it."""
    from app.modules.killchain.chains import load_chains

    out: dict[str, set[str]] = {
        d.id: set(d.attack_ids) for d in identity.load_detections().detections
    }
    for chain in load_chains().chains:
        for stage in chain.stages:
            for det in stage.detection_ids:
                out.setdefault(det, set()).add(stage.attack_id)
    return {k: sorted(v) for k, v in out.items()}


def _ip_of(r: LogRecord) -> str | None:
    ip = r.body.get("IPAddress") or r.body.get("IpAddress")
    return str(ip) if ip else None


def _user_of(r: LogRecord) -> str | None:
    upn = r.body.get("UserPrincipalName") or r.get("InitiatedBy", "user", "userPrincipalName")
    return str(upn) if upn else None


def _detail(r: LogRecord) -> str:
    b = r.body
    if r.table == "AuditLogs":
        return str(b.get("OperationName") or "")
    if r.table == "AADUserRiskEvents":
        return f"risk: {b.get('RiskEventType')}"
    parts = [
        f"result {b.get('ResultType')}",
        str(b.get("AuthenticationProtocol") or ""),
        str((b.get("LocationDetails") or {}).get("countryOrRegion") or ""),
        str((b.get("DeviceDetail") or {}).get("operatingSystem") or ""),
    ]
    return " · ".join(p for p in parts if p)


def _trusted(r: LogRecord, nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    ip = _ip_of(r)
    if not ip or not nets:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)


def _sigma_hits(det: identity.IdentityDetection, records: list[LogRecord]) -> set[str] | None:
    from app.modules.bianca import correlation

    if det.sigma_correlation is not None:
        bases, corr = correlation.parse(det.sigma_correlation)
        return correlation.run(bases, corr, records)
    if det.sigma_rule is not None:
        try:
            return identity.sigma_fired(det.sigma_rule, records)
        except identity.SigmaUnsupported:
            return None
    return None


def _span(records: list[LogRecord]) -> tuple[datetime, datetime] | None:
    times = [identity._ts(r.body["TimeGenerated"]) for r in records]
    return (min(times), max(times)) if times else None


def run(
    data: bytes,
    *,
    table_hint: str | None = None,
    baseline: bool = False,
    tuning: Tuning | None = None,
    base_context: EvalContext | None = None,
) -> TestFireReport:
    tuning = tuning or Tuning()
    nets = tuning.networks()
    parsed = parse_logs(data, table_hint)
    records = parsed.records
    ctx = tuning.context(base_context or EvalContext.from_settings())

    by_table: dict[str, list[LogRecord]] = {t: [] for t in LOG_TABLES}
    for r in records:
        by_table.setdefault(r.table, []).append(r)
    by_key = {r.key: r for r in records}

    span = _span(records)
    span_days = None
    if span:
        span_days = round(max((span[1] - span[0]).total_seconds() / 86400, 1 / 24), 3)

    techniques = technique_map()
    results: list[DetectionResult] = []
    for det in identity.load_detections().detections:
        fired_keys = identity.evaluate(det.id, records, ctx)
        if fired_keys is None:
            continue  # mail/proxy detections with no log evaluator: production query only
        state, missing, partial = readiness(
            det.id, by_table, hosting_asns_set=bool(tuning.hosting_asns)
        )
        if any(m.endswith("(in no row)") for m in missing):
            # A field the logic reads is absent from every row: its "hits" would be artefacts
            # of the missing field (e.g. every row "lacks" a device id), not findings.
            fired_keys = set()
        fired = [by_key[k] for k in sorted(fired_keys or ())]
        sigma_keys = _sigma_hits(det, records)
        kept = [r for r in fired if not _trusted(r, nets)]
        kept.sort(key=lambda r: identity._ts(r.body["TimeGenerated"]))
        fspan = _span(kept)
        fpd = None
        if baseline and span_days:
            fpd = round(len(kept) / span_days, 2)
        results.append(
            DetectionResult(
                id=det.id,
                name=det.name,
                attack_ids=techniques.get(det.id, det.attack_ids),
                readiness=state,
                missing=missing,
                partial=partial,
                fired_rows=len(kept),
                suppressed_rows=len(fired) - len(kept),
                users=sorted({u for r in kept if (u := _user_of(r))}),
                ips=sorted({i for r in kept if (i := _ip_of(r))}),
                first_seen=fspan[0].isoformat() if fspan else None,
                last_seen=fspan[1].isoformat() if fspan else None,
                false_positives_per_day=fpd,
                sigma_rows=None if sigma_keys is None else len(sigma_keys),
                sigma_agrees=None if sigma_keys is None else sigma_keys == set(fired_keys or ()),
                evidence=[
                    Evidence(
                        key=r.key,
                        table=r.table,
                        time=str(r.body.get("TimeGenerated")),
                        user=_user_of(r),
                        ip=_ip_of(r),
                        detail=_detail(r),
                    )
                    for r in kept[:EVIDENCE_ROWS]
                ],
                response=det.response,
            )
        )

    tables = []
    for t, rows in by_table.items():
        s = _span(rows)
        tables.append(
            TableStat(
                table=t,
                rows=len(rows),
                first_seen=s[0].isoformat() if s else None,
                last_seen=s[1].isoformat() if s else None,
            )
        )
    summary = Counter(r.readiness for r in results)
    return TestFireReport(
        input_sha256=hashlib.sha256(data).hexdigest(),
        input_bytes=len(data),
        formats=sorted(parsed.formats),
        baseline=baseline,
        tables=tables,
        events=len(records),
        skipped_rows=parsed.skipped,
        ignored_events=parsed.ignored,
        span_days=span_days,
        tuning=tuning,
        summary={
            "ready": summary["ready"],
            "degraded": summary["degraded"],
            "blind": summary["blind"],
            "firing": sum(1 for r in results if r.fired_rows),
        },
        detections=results,
    )


# --- bundled sample exports (for the demo: the fictional Grey Holdings tenant) --

SAMPLE_SETS: dict[str, tuple[str, ...]] = {
    # A complete export: Graph sign-ins (interactive and not), directory audits and risk.
    "graph-full": (
        "graph_signins.json",
        "graph_directory_audits.json",
        "graph_risk_detections.json",
    ),
    # What most teams hand over first: only the interactive sign-in CSV from the portal.
    "portal-signins-only": ("entra_portal_signins.csv",),
    # The same story from other identity providers.
    "okta": ("okta_system_log.json",),
    "google-workspace": ("google_workspace_reports.json",),
}


def sample_bundle(name: str) -> bytes:
    from app.core.config import get_settings

    files = SAMPLE_SETS.get(name)
    if files is None:
        raise TestFireError(f"sample must be one of {', '.join(SAMPLE_SETS)}")
    folder = get_settings().fixtures_dir / "testfire"
    exports: list[Any] = []
    for f in files:
        text = (folder / f).read_text(encoding="utf-8")
        exports.append(json.loads(text) if f.endswith(".json") else text)
    return json.dumps({"exports": exports}).encode()


# --- from evidence to the Ledger ---------------------------------------------


def ledger_entries(run: Any) -> list[dict[str, Any]]:
    """Turn a Test Fire run into Bianca's Ledger outcomes, per ATT&CK technique.

    * a detection for the technique fired on the client's logs -> ``logged`` (the telemetry is
      there and the logic finds it; the blue team upgrades it to ``alerted`` if their SIEM
      actually raised it);
    * every detection for the technique is blind -> ``missed`` (no telemetry, so nothing could
      have caught it);
    * otherwise (ready but quiet) nothing is recorded: absence of a hit proves nothing.

    Baseline runs measure noise, not coverage, and are refused.
    """
    if run.baseline:
        raise TestFireError("a baseline run measures false positives, not coverage")
    by_tech: dict[str, list[dict[str, Any]]] = {}
    for r in run.results_json:
        for t in r.get("attack_ids", []):
            by_tech.setdefault(t, []).append(r)
    out = []
    for tech, dets in sorted(by_tech.items()):
        fired = [d for d in dets if d.get("fired_rows")]
        if fired:
            names = ", ".join(d["id"] for d in fired)
            out.append(
                {
                    "technique": tech,
                    "outcome": "logged",
                    "notes": f"Test Fire #{run.id}: {names} fired on the exported logs. "
                    "Record 'alerted' if the SIEM raised it.",
                }
            )
        elif all(d.get("readiness") == "blind" for d in dets):
            missing = sorted({m for d in dets for m in d.get("missing", [])})
            out.append(
                {
                    "technique": tech,
                    "outcome": "missed",
                    "notes": f"Test Fire #{run.id}: telemetry absent — " + "; ".join(missing),
                }
            )
    return out


# --- persistence (summary only) and audit ------------------------------------


class TestFireRunRead(BaseModel):
    __test__ = False

    id: int
    engagement_id: int
    label: str
    input_sha256: str
    input_bytes: int
    events: int
    span_start: datetime | None
    span_end: datetime | None
    baseline: bool
    formats: list[str]
    summary: dict[str, int]
    results: list[dict[str, Any]]
    tuning: dict[str, Any]
    created_at: datetime


class TestFireResponse(BaseModel):
    __test__ = False

    run: TestFireRunRead
    report: TestFireReport


def _kept_result(r: DetectionResult) -> dict[str, Any]:
    """What is persisted per detection: counts and readiness, no users or IPs."""
    return {
        "id": r.id,
        "name": r.name,
        "attack_ids": r.attack_ids,
        "readiness": r.readiness,
        "missing": r.missing,
        "partial": r.partial,
        "fired_rows": r.fired_rows,
        "suppressed_rows": r.suppressed_rows,
        "distinct_users": len(r.users),
        "distinct_ips": len(r.ips),
        "first_seen": r.first_seen,
        "last_seen": r.last_seen,
        "false_positives_per_day": r.false_positives_per_day,
    }


def to_read(row: Any) -> TestFireRunRead:
    return TestFireRunRead(
        id=row.id,
        engagement_id=row.engagement_id,
        label=row.label,
        input_sha256=row.input_sha256,
        input_bytes=row.input_bytes,
        events=row.events,
        span_start=row.span_start,
        span_end=row.span_end,
        baseline=row.baseline,
        formats=row.formats_json,
        summary=row.summary_json,
        results=row.results_json,
        tuning=row.tuning_json,
        created_at=row.created_at,
    )


def record_run(
    session: Any, actor: Any, engagement_id: int, report: TestFireReport, label: str = ""
) -> Any:
    from app.core import audit
    from app.models.testfire import TestFireRun
    from app.modules.commission import service as commission

    commission.get_engagement(session, engagement_id)
    starts = [t.first_seen for t in report.tables if t.first_seen]
    ends = [t.last_seen for t in report.tables if t.last_seen]
    row = TestFireRun(
        engagement_id=engagement_id,
        actor_id=actor.id,
        label=label[:120],
        input_sha256=report.input_sha256,
        input_bytes=report.input_bytes,
        events=report.events,
        span_start=min(datetime.fromisoformat(s) for s in starts) if starts else None,
        span_end=max(datetime.fromisoformat(s) for s in ends) if ends else None,
        baseline=report.baseline,
        formats_json=report.formats,
        summary_json=report.summary,
        results_json=[_kept_result(r) for r in report.detections],
        tuning_json=report.tuning.model_dump(),
    )
    session.add(row)
    session.flush()
    audit.record(
        session,
        engagement_id=engagement_id,
        actor_id=actor.id,
        module="bianca",
        action="testfire.run",
        payload={
            "run_id": row.id,
            "input_sha256": report.input_sha256,
            "events": report.events,
            "baseline": report.baseline,
            "summary": report.summary,
            "firing": sorted(r.id for r in report.detections if r.fired_rows),
        },
    )
    _audit_regression(session, actor, engagement_id, row)
    session.commit()
    session.refresh(row)
    return row


def _audit_regression(session: Any, actor: Any, engagement_id: int, row: Any) -> None:
    """A run that lost readiness writes its own audit event, so the client's SIEM (fed by audit
    streaming) alerts on it the moment a scheduled Test Fire uploads. Ids and verdicts only."""
    from app.core import audit
    from app.modules.bianca import drift

    report = drift.report(engagement_id, runs(session, engagement_id))
    if report.status != "regressed" or report.latest_run_id != row.id:
        return
    audit.record(
        session,
        engagement_id=engagement_id,
        actor_id=actor.id,
        module="bianca",
        action="testfire.regressed",
        payload={
            "run_id": row.id,
            "compared_to_run_id": report.compared_to_run_id,
            "changes": [
                {
                    "detection_id": c.detection_id,
                    "kind": c.kind,
                    "before": c.before,
                    "after": c.after,
                    "severity": c.severity,
                    "newly_missing": c.newly_missing,
                }
                for c in report.changes
                if c.kind in ("regressed", "dropped", "noisier")
            ],
            "volume_dropped": bool(report.volume and report.volume.dropped),
            "summary": report.summary,
        },
    )


def get_run(session: Any, engagement_id: int, run_id: int) -> Any:
    from fastapi import HTTPException

    from app.models.testfire import TestFireRun

    row = session.get(TestFireRun, run_id)
    if row is None or row.engagement_id != engagement_id:
        raise HTTPException(status_code=404, detail="test_fire_run_not_found")
    return row


def runs(session: Any, engagement_id: int) -> list[Any]:
    from sqlmodel import col, select

    from app.models.testfire import TestFireRun
    from app.modules.commission import service as commission

    commission.get_engagement(session, engagement_id)
    return list(
        session.exec(
            select(TestFireRun)
            .where(TestFireRun.engagement_id == engagement_id)
            .order_by(col(TestFireRun.id))
        ).all()
    )
