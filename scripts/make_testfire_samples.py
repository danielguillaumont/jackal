"""Regenerate the Test Fire sample exports in `fixtures/testfire/` from the synthetic events.

The samples are the same fictional Grey Holdings events as `fixtures/synthetic_signin_events.json`,
re-shaped into the formats a defender actually exports, so the Test Fire's parsers are tested on
the real shapes and the demo has something to upload:

* `graph_signins.json`          — Microsoft Graph /auditLogs/signIns page (interactive and not)
* `graph_directory_audits.json` — Microsoft Graph /auditLogs/directoryAudits page
* `graph_risk_detections.json`  — Microsoft Graph /identityProtection/riskDetections page
* `loganalytics_signinlogs.csv` — a Log Analytics CSV export of SigninLogs (dynamic columns as JSON)
* `entra_portal_signins.csv`    — the Entra admin center "Download sign-ins" CSV
* `okta_system_log.json`        — the Okta System Log (/api/v1/logs) for the same story
* `google_workspace_reports.json` — Google Workspace Admin SDK Reports activities (login, admin,
                                  user_accounts, token)

    python scripts/make_testfire_samples.py
"""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "fixtures" / "synthetic_signin_events.json"
OUT = ROOT / "fixtures" / "testfire"


def _strip(ev: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in ev.items() if not k.startswith("_")}


def graph_signin(ev: dict[str, Any], interactive: bool, i: int) -> dict[str, Any]:
    dev = ev.get("DeviceDetail") or {}
    loc = ev.get("LocationDetails") or {}
    item: dict[str, Any] = {
        "id": f"00000000-0000-4000-8000-{i:012d}",
        "createdDateTime": ev["TimeGenerated"],
        "userPrincipalName": ev.get("UserPrincipalName"),
        "appDisplayName": ev.get("AppDisplayName"),
        "ipAddress": ev.get("IPAddress"),
        "isInteractive": interactive,
        "authenticationProtocol": ev.get("AuthenticationProtocol"),
        "correlationId": ev.get("CorrelationId") or f"corr-{i}",
        "status": {"errorCode": ev.get("ResultType", 0)},
        "deviceDetail": {
            "deviceId": dev.get("deviceId", ""),
            "operatingSystem": dev.get("operatingSystem"),
            "browser": dev.get("browser"),
            "isManaged": dev.get("isManaged"),
            "isCompliant": dev.get("isCompliant"),
        },
        "location": {"countryOrRegion": loc.get("countryOrRegion"), "city": loc.get("city")},
    }
    if ev.get("SessionId"):
        item["sessionId"] = ev["SessionId"]  # beta endpoint field
    if ev.get("AutonomousSystemNumber") is not None:
        item["autonomousSystemNumber"] = ev["AutonomousSystemNumber"]
    if ev.get("MfaDetail"):
        item["mfaDetail"] = ev["MfaDetail"]
    return item


def graph_audit(ev: dict[str, Any], i: int) -> dict[str, Any]:
    return {
        "id": f"Directory_{i:08d}",
        "activityDateTime": ev["TimeGenerated"],
        "activityDisplayName": ev["OperationName"],
        "category": "UserManagement",
        "result": "success",
        "initiatedBy": ev.get("InitiatedBy") or {},
        "targetResources": ev.get("TargetResources") or [],
    }


def graph_risk(ev: dict[str, Any], i: int) -> dict[str, Any]:
    return {
        "id": f"risk-{i}",
        "detectedDateTime": ev["TimeGenerated"],
        "riskEventType": ev["RiskEventType"],
        "riskLevel": ev.get("RiskLevel"),
        "userPrincipalName": ev.get("UserPrincipalName"),
        "ipAddress": ev.get("IpAddress"),
    }


def loganalytics_csv(rows: list[dict[str, Any]]) -> str:
    cols = ["TimeGenerated [UTC]", "Type"]
    for r in rows:
        for k in r:
            if k not in cols and k not in ("TimeGenerated",):
                cols.append(k)
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols, lineterminator="\n")
    w.writeheader()
    for r in rows:
        out: dict[str, Any] = {"TimeGenerated [UTC]": r["TimeGenerated"], "Type": "SigninLogs"}
        for k, v in r.items():
            if k == "TimeGenerated":
                continue
            out[k] = json.dumps(v) if isinstance(v, dict | list) else v
        w.writerow(out)
    return buf.getvalue()


PORTAL_HEADER = [
    "Date (UTC)",
    "Request ID",
    "User",
    "Username",
    "Application",
    "IP address",
    "Location",
    "Status",
    "Sign-in error code",
    "Authentication Protocol",
    "Device ID",
    "Operating System",
    "Browser",
    "Compliant",
    "Managed",
    "Multifactor authentication auth method",
]


def portal_csv(rows: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(PORTAL_HEADER)
    for i, r in enumerate(rows):
        dev = r.get("DeviceDetail") or {}
        code = r.get("ResultType", 0)
        w.writerow(
            [
                r["TimeGenerated"],
                f"req-{i}",
                (r.get("UserPrincipalName") or "").split("@")[0].replace(".", " ").title(),
                r.get("UserPrincipalName", ""),
                r.get("AppDisplayName", ""),
                r.get("IPAddress", ""),
                "",
                "Success" if code == 0 else "Failure",
                code,
                r.get("AuthenticationProtocol", ""),
                dev.get("deviceId", ""),
                dev.get("operatingSystem", ""),
                dev.get("browser", ""),
                "" if dev.get("isCompliant") is None else str(dev["isCompliant"]).lower(),
                "" if dev.get("isManaged") is None else str(dev["isManaged"]).lower(),
                (r.get("MfaDetail") or {}).get("authMethod", ""),
            ]
        )
    return buf.getvalue()


def _okta_event(ev: dict[str, Any], event_type: str, result: str, i: int) -> dict[str, Any]:
    dev = ev.get("DeviceDetail") or {}
    loc = ev.get("LocationDetails") or {}
    item: dict[str, Any] = {
        "uuid": f"okta-{i:06d}",
        "published": ev["TimeGenerated"],
        "eventType": event_type,
        "outcome": {"result": result},
        "actor": {"alternateId": ev.get("UserPrincipalName"), "type": "User"},
        "client": {
            "ipAddress": ev.get("IPAddress"),
            "geographicalContext": {"country": loc.get("countryOrRegion")},
            "userAgent": {"os": dev.get("operatingSystem"), "browser": dev.get("browser")},
        },
        "authenticationContext": {"externalSessionId": ev.get("SessionId") or f"okta-sess-{i}"},
        "securityContext": {"asNumber": ev.get("AutonomousSystemNumber")},
        "target": [],
    }
    if "deviceId" in dev or "isManaged" in dev:
        item["device"] = {"id": dev.get("deviceId") or None, "managed": dev.get("isManaged")}
    return item


def okta_log(src: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for e in (_strip(x) for x in src["SigninLogs"]):
        i = len(out)
        code = e.get("ResultType", 0)
        if e.get("AuthenticationProtocol") == "deviceCode":
            item = _okta_event(e, "app.oauth2.as.token.grant", "SUCCESS", i)
            grant = "urn:ietf:params:oauth:grant-type:device_code"
            item["debugContext"] = {"debugData": {"grantType": grant}}
        elif code == 50126:
            item = _okta_event(e, "user.session.start", "FAILURE", i)
            item["outcome"]["reason"] = "INVALID_CREDENTIALS"
        elif code == 500121:
            item = _okta_event(e, "user.mfa.okta_verify.deny_push", "DENY", i)
        elif e.get("MfaDetail"):
            item = _okta_event(e, "user.authentication.auth_via_mfa", "SUCCESS", i)
            method = str(e["MfaDetail"].get("authMethod") or "")
            name = "SMS Authentication" if "sms" in method.lower() else method
            item["target"] = [{"type": "AuthenticatorEnrollment", "displayName": name}]
        else:
            item = _okta_event(e, "user.session.start", "SUCCESS", i)
        out.append(item)
    for e in (_strip(x) for x in src["AADNonInteractiveUserSignInLogs"]):
        out.append(_okta_event(e, "user.authentication.sso", "SUCCESS", len(out)))
    for a in (_strip(x) for x in src["AuditLogs"]):
        actor = (a.get("InitiatedBy") or {}).get("user", {}).get("userPrincipalName")
        targets = a.get("TargetResources") or []
        op = a["OperationName"]
        base = {
            "uuid": f"okta-{len(out):06d}",
            "published": a["TimeGenerated"],
            "outcome": {"result": "SUCCESS"},
            "actor": {"alternateId": actor, "type": "User"},
        }
        if op.startswith("Reset"):
            base["eventType"] = "user.mfa.factor.reset_all"
            base["target"] = [
                {"type": "User", "alternateId": t.get("userPrincipalName")} for t in targets
            ]
        elif op == "User registered security info":
            base["eventType"] = "user.mfa.factor.activate"
            label = " ".join(f"{t.get('displayName') or ''}" for t in targets).strip()
            base["target"] = [{"type": "AuthenticatorEnrollment", "displayName": label}]
            upn = next(
                (t.get("userPrincipalName") for t in targets if t.get("userPrincipalName")), None
            )
            if upn:
                base["actor"]["alternateId"] = upn
        elif op == "Consent to application":
            base["eventType"] = "app.oauth2.as.consent.grant"
            base["target"] = [
                {"type": "AppInstance", "displayName": t.get("displayName")} for t in targets
            ]
            scopes = " ".join(str(t.get("modifiedProperties") or "") for t in targets)
            base["debugContext"] = {"debugData": {"grantedScopes": scopes}}
        else:
            continue
        out.append(base)
    out.sort(key=lambda x: x["published"])
    return out


GOOGLE_SCOPES = "https://mail.google.com/ https://www.googleapis.com/auth/drive"


def _google_activity(
    when: str,
    app: str,
    actor: str | None,
    events: list[dict[str, Any]],
    ip: str | None = None,
    region: str | None = None,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "kind": "admin#reports#activity",
        "id": {"time": when, "applicationName": app, "uniqueQualifier": "0"},
        "actor": {"email": actor},
        "events": events,
    }
    if ip:
        item["ipAddress"] = ip
    if region:
        item["networkInfo"] = {"regionCode": region}
    return item


def google_reports(src: dict[str, Any]) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    for e in (_strip(x) for x in src["SigninLogs"]):
        code = e.get("ResultType", 0)
        params: list[dict[str, Any]] = [{"name": "login_type", "value": "google_password"}]
        if code == 50126:
            name = "login_failure"
            params.append({"name": "login_failure_type", "value": "login_failure_invalid_password"})
        elif code == 500121:
            name = "login_challenge"
            params.append({"name": "login_challenge_status", "value": "Challenge Failed"})
        else:
            name = "login_success"
            method = str((e.get("MfaDetail") or {}).get("authMethod") or "")
            chosen = "idv_preregistered_phone" if "sms" in method.lower() else "password"
            params.append({"name": "login_challenge_method", "multiValue": [chosen]})
        region = (e.get("LocationDetails") or {}).get("countryOrRegion")
        items.append(
            _google_activity(
                e["TimeGenerated"],
                "login",
                e.get("UserPrincipalName"),
                [{"type": "login", "name": name, "parameters": params}],
                ip=e.get("IPAddress"),
                region=region,
            )
        )
    for a in (_strip(x) for x in src["AuditLogs"]):
        actor = (a.get("InitiatedBy") or {}).get("user", {}).get("userPrincipalName")
        targets = a.get("TargetResources") or []
        op = a["OperationName"]
        if op.startswith("Reset"):
            for t in targets:
                items.append(
                    _google_activity(
                        a["TimeGenerated"],
                        "admin",
                        actor,
                        [
                            {
                                "type": "USER_SETTINGS",
                                "name": "CHANGE_PASSWORD",
                                "parameters": [
                                    {"name": "USER_EMAIL", "value": t.get("userPrincipalName")}
                                ],
                            }
                        ],
                    )
                )
        elif op == "User registered security info":
            label = " ".join(str(t.get("displayName") or "") for t in targets).lower()
            upn = next(
                (t.get("userPrincipalName") for t in targets if t.get("userPrincipalName")), actor
            )
            name = "recovery_phone_edit" if "phone" in label or "sms" in label else "2sv_enroll"
            items.append(
                _google_activity(
                    a["TimeGenerated"],
                    "user_accounts",
                    upn,
                    [{"type": "2sv_change", "name": name, "parameters": []}],
                )
            )
        elif op == "Consent to application":
            for t in targets:
                items.append(
                    _google_activity(
                        a["TimeGenerated"],
                        "token",
                        actor,
                        [
                            {
                                "type": "auth",
                                "name": "authorize",
                                "parameters": [
                                    {"name": "app_name", "value": t.get("displayName")},
                                    {"name": "scope", "multiValue": GOOGLE_SCOPES.split()},
                                ],
                            }
                        ],
                    )
                )
    items.sort(key=lambda x: x["id"]["time"], reverse=True)  # the API returns newest first
    return {"kind": "admin#reports#activities", "items": items}


def main() -> None:
    src = json.loads(SOURCE.read_text(encoding="utf-8"))
    signins = [_strip(e) for e in src["SigninLogs"]]
    noninteractive = [_strip(e) for e in src["AADNonInteractiveUserSignInLogs"]]
    OUT.mkdir(exist_ok=True)
    graph = [graph_signin(e, True, i) for i, e in enumerate(signins)] + [
        graph_signin(e, False, len(signins) + i) for i, e in enumerate(noninteractive)
    ]
    files = {
        "graph_signins.json": json.dumps(
            {"value": graph},
            indent=1,
        ),
        "graph_directory_audits.json": json.dumps(
            {"value": [graph_audit(_strip(e), i) for i, e in enumerate(src["AuditLogs"])]},
            indent=1,
        ),
        "graph_risk_detections.json": json.dumps(
            {"value": [graph_risk(_strip(e), i) for i, e in enumerate(src["AADUserRiskEvents"])]},
            indent=1,
        ),
        "loganalytics_signinlogs.csv": loganalytics_csv(signins),
        "entra_portal_signins.csv": portal_csv(signins),
        "okta_system_log.json": json.dumps(okta_log(src), indent=1),
        "google_workspace_reports.json": json.dumps(google_reports(src), indent=1),
    }
    for name, text in files.items():
        (OUT / name).write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8")
        print(f"wrote fixtures/testfire/{name}")


if __name__ == "__main__":
    main()
