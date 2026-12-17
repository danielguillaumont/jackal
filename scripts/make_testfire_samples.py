"""Regenerate the Test Fire sample exports in `fixtures/testfire/` from the synthetic events.

The samples are the same fictional Grey Holdings events as `fixtures/synthetic_signin_events.json`,
re-shaped into the formats a defender actually exports, so the Test Fire's parsers are tested on
the real shapes and the demo has something to upload:

* `graph_signins.json`          — Microsoft Graph /auditLogs/signIns page (interactive and not)
* `graph_directory_audits.json` — Microsoft Graph /auditLogs/directoryAudits page
* `graph_risk_detections.json`  — Microsoft Graph /identityProtection/riskDetections page
* `loganalytics_signinlogs.csv` — a Log Analytics CSV export of SigninLogs (dynamic columns as JSON)
* `entra_portal_signins.csv`    — the Entra admin center "Download sign-ins" CSV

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
    }
    for name, text in files.items():
        (OUT / name).write_text(text + ("" if text.endswith("\n") else "\n"), encoding="utf-8")
        print(f"wrote fixtures/testfire/{name}")


if __name__ == "__main__":
    main()
