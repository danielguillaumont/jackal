"""Live Test Fire: pull identity logs straight from a Log Analytics workspace (Microsoft Sentinel).

The Test Fire normally reads files a defender exported by hand. That is fine for one exercise and
useless for "tell me the day a detection goes blind". This connector queries the workspace through
the Log Analytics Query API, so `scripts/test_fire.py --workspace` can run on a schedule.

It is opt-in and runs where the credentials live (a CI runner or a CronJob), never inside the API:
Jackal's server never holds Azure credentials. Only these hosts are ever contacted, so a token or
client secret can't be sent anywhere else:

- the Log Analytics Query API of the chosen Azure cloud;
- that cloud's Entra token endpoint, only when a client secret is used instead of a token.

What is pulled is minimised: per table, only the columns the detections, the readiness checks and
the evidence rows read, for the chosen window. Missing columns come back empty (`column_ifexists`),
so a workspace without one is reported as degraded by readiness, not as a failed query. Logs stay
in memory; the caller decides whether to upload the summary-only run to Jackal.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

MAX_DAYS = 30
MAX_RESPONSE_BYTES = 128 * 1024 * 1024

# cloud -> (query API host, token host, token scope)
CLOUDS: dict[str, tuple[str, str, str]] = {
    "public": (
        "api.loganalytics.io",
        "login.microsoftonline.com",
        "https://api.loganalytics.io/.default",
    ),
    "usgov": (
        "api.loganalytics.us",
        "login.microsoftonline.us",
        "https://api.loganalytics.us/.default",
    ),
    "china": (
        "api.loganalytics.azure.cn",
        "login.chinacloudapi.cn",
        "https://api.loganalytics.azure.cn/.default",
    ),
}

_SIGNIN = (
    "TimeGenerated",
    "UserPrincipalName",
    "IPAddress",
    "ResultType",
    "AppDisplayName",
    "ResourceDisplayName",
    "AuthenticationProtocol",
    "AutonomousSystemNumber",
    "SessionId",
    "Status",
    "LocationDetails",
    "DeviceDetail",
    "MfaDetail",
)
# What the Test Fire reads from each table; pinned against the full sample by a test.
COLUMNS: dict[str, tuple[str, ...]] = {
    "SigninLogs": _SIGNIN,
    "AADNonInteractiveUserSignInLogs": _SIGNIN,
    "AuditLogs": ("TimeGenerated", "OperationName", "InitiatedBy", "TargetResources"),
    "AADUserRiskEvents": (
        "TimeGenerated",
        "UserPrincipalName",
        "IpAddress",
        "RiskEventType",
        "RiskLevel",
    ),
}

_WORKSPACE_ID = re.compile(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")

Poster = Callable[[str, bytes, dict[str, str]], tuple[int, bytes]]


class LogAnalyticsError(RuntimeError):
    """The workspace could not be queried. The message never carries a credential."""


@dataclass(frozen=True)
class Pull:
    rows: list[dict[str, Any]]
    per_table: dict[str, int]
    missing_tables: list[str]


def query_for(table: str, days: int, limit: int) -> str:
    cols = ", ".join(
        "TimeGenerated" if c == "TimeGenerated" else f'{c} = column_ifexists("{c}", "")'
        for c in COLUMNS[table]
    )
    return f"{table}\n| where TimeGenerated > ago({days}d)\n| project {cols}\n| take {limit}"


def http_post(url: str, body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310 (host allowlisted)
            data: bytes = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise LogAnalyticsError("the workspace answered with more than 128 MiB")
            return int(resp.status), data
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read(64 * 1024)
    except (urllib.error.URLError, TimeoutError) as exc:
        raise LogAnalyticsError(f"could not reach the workspace ({type(exc).__name__})") from exc


def _cloud(cloud: str) -> tuple[str, str, str]:
    if cloud not in CLOUDS:
        raise LogAnalyticsError(f"cloud must be one of {', '.join(CLOUDS)}")
    return CLOUDS[cloud]


def _error_code(body: bytes) -> str:
    try:
        err = json.loads(body).get("error") or {}
    except (ValueError, AttributeError):
        return "unreadable_error"
    code = err.get("code") or err.get("error") if isinstance(err, dict) else err
    return re.sub(r"[^A-Za-z0-9_.-]", "", str(code))[:80] or "unknown_error"


def _missing_table(body: bytes) -> bool:
    """Log Analytics answers a query on a table the workspace has never received with a 400
    whose error chain says it failed to resolve the table."""
    try:
        text = json.dumps(json.loads(body).get("error"))
    except (ValueError, AttributeError):
        return False
    return "resolve table" in text.lower()


def client_credentials_token(
    tenant: str, client_id: str, secret: str, cloud: str = "public", post: Poster | None = None
) -> str:
    """An app-only token for the Log Analytics API (the app needs Log Analytics Reader)."""
    post = post or http_post
    _, login, scope = _cloud(cloud)
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", tenant):
        raise LogAnalyticsError("tenant must be a tenant id or domain")
    form = urllib.parse.urlencode(
        {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret,
            "scope": scope,
        }
    ).encode()
    status, body = post(
        f"https://{login}/{tenant}/oauth2/v2.0/token",
        form,
        {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
    )
    if status != 200:
        raise LogAnalyticsError(f"token request refused ({status}, {_error_code(body)})")
    token = json.loads(body).get("access_token")
    if not isinstance(token, str) or not token:
        raise LogAnalyticsError("token response had no access_token")
    return token


def tables_to_rows(table: str, response: dict[str, Any]) -> list[dict[str, Any]]:
    """Log Analytics' {"tables": [{"columns": [...], "rows": [[...]]}]} as row dicts, tagged
    with their table the way a Sentinel export carries `Type`."""
    out: list[dict[str, Any]] = []
    for t in response.get("tables") or []:
        names = [c["name"] for c in t.get("columns") or []]
        for row in t.get("rows") or []:
            out.append({**dict(zip(names, row, strict=True)), "Type": table})
    return out


def pull(
    workspace_id: str,
    token: str,
    *,
    days: int = 7,
    limit: int = 250_000,
    cloud: str = "public",
    post: Poster | None = None,
) -> Pull:
    """Query every table the identity detections read, over the last `days` days."""
    post = post or http_post
    if not _WORKSPACE_ID.match(workspace_id):
        raise LogAnalyticsError("workspace must be the workspace id (a GUID), not its name")
    if not 1 <= days <= MAX_DAYS:
        raise LogAnalyticsError(f"days must be 1 to {MAX_DAYS}")
    host, _, _ = _cloud(cloud)
    url = f"https://{host}/v1/workspaces/{workspace_id}/query"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    rows: list[dict[str, Any]] = []
    per_table: dict[str, int] = {}
    missing: list[str] = []
    for table in COLUMNS:
        body = json.dumps(
            {"query": query_for(table, days, limit + 1), "timespan": f"P{days}D"}
        ).encode()
        status, data = post(url, body, headers)
        if status == 400 and _missing_table(data):
            # The table doesn't exist in this workspace (its connector was never enabled):
            # that is exactly the blind spot the Test Fire reports, not a failure.
            missing.append(table)
            per_table[table] = 0
            continue
        if status != 200:
            raise LogAnalyticsError(f"{table}: query refused ({status}, {_error_code(data)})")
        got = tables_to_rows(table, json.loads(data))
        if len(got) > limit:
            raise LogAnalyticsError(
                f"{table}: more than {limit} events in {days} days; use fewer --days"
            )
        per_table[table] = len(got)
        rows.extend(got)
    return Pull(rows=rows, per_table=per_table, missing_tables=missing)


def to_export(p: Pull) -> bytes:
    """The pulled rows as one Test Fire input (a Log Analytics JSON export)."""
    return json.dumps(p.rows, default=str).encode()
