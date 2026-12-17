"""Test Fire normalizers for identity providers other than Entra ID: Okta and Google Workspace.

Jackal's identity detections are written against the Entra / Sentinel schema (SigninLogs,
AADNonInteractiveUserSignInLogs, AuditLogs, AADUserRiskEvents). Most of the attacks they hunt are
not Microsoft-specific — password spray, MFA fatigue, help-desk MFA reset, SIM swap, consent
phishing, session replay — so this module maps the equivalent Okta and Google Workspace events
onto the same shape, and the same evaluators run unchanged. Where a provider simply does not log
what a detection needs, nothing is invented: the Test Fire reports that detection as blind or
degraded, which is itself the finding.

Okta System Log (``/api/v1/logs``, a JSON array or NDJSON):

    user.session.start                    -> SigninLogs (success 0; bad password 50126)
    user.authentication.auth_via_mfa      -> SigninLogs (success 0 with MfaDetail; failure 500121)
    system.push.send_factor_verify_push,
    user.mfa.okta_verify.deny_push        -> SigninLogs 500121 (an unsatisfied MFA prompt)
    user.authentication.sso               -> AADNonInteractiveUserSignInLogs (session = the Okta
                                             externalSessionId, so replay across countries shows)
    app.oauth2.as.token.grant (device_code grant) -> SigninLogs AuthenticationProtocol deviceCode
    user.account.reset_password           -> AuditLogs "Reset password (by admin)"
    user.mfa.factor.reset_all             -> AuditLogs "Reset user MFA methods"
    user.mfa.factor.activate              -> AuditLogs "User registered security info"
    app.oauth2.as.consent.grant           -> AuditLogs "Consent to application"

Google Workspace Admin SDK Reports (``activities.list`` for login, user_accounts, admin, token):

    login / login_success                 -> SigninLogs 0 (MfaDetail from login_challenge_method)
    login / login_failure                 -> SigninLogs 50126 for a bad password
    login / login_challenge (failed)      -> SigninLogs 500121
    admin / CHANGE_PASSWORD               -> AuditLogs "Reset password (by admin)"
    admin / UNENROLL_USER_FROM_STRONG_AUTH-> AuditLogs "Reset user MFA methods"
    user_accounts / 2sv_enroll, recovery_phone_edit -> AuditLogs "User registered security info"
    token / authorize                     -> AuditLogs "Consent to application"

Google's login log has no non-interactive session stream, no device id and no device-code flag,
so token replay, missing-device-id and device-code come back blind or degraded on Google exports.
"""

from __future__ import annotations

from typing import Any

Row = tuple[str, dict[str, Any]]

# --- Okta ---------------------------------------------------------------------

_OKTA_BAD_PASSWORD = {"INVALID_CREDENTIALS", "VERIFICATION_ERROR", "INVALID_PASSWORD"}
_OKTA_OK = {"SUCCESS", "ALLOW"}


def is_okta(item: dict[str, Any]) -> bool:
    return "eventType" in item and "published" in item


def _okta_user(actor: dict[str, Any]) -> str | None:
    return actor.get("alternateId") if isinstance(actor, dict) else None


def _okta_factor(item: dict[str, Any]) -> str:
    parts = [str(t.get("displayName") or "") for t in item.get("target") or [] if t]
    debug = (item.get("debugContext") or {}).get("debugData") or {}
    parts += [str(debug.get(k) or "") for k in ("factor", "factorType", "authnMethod")]
    return " ".join(p for p in parts if p).strip()


def _okta_signin_base(item: dict[str, Any]) -> dict[str, Any]:
    client = item.get("client") or {}
    geo = client.get("geographicalContext") or {}
    ua = client.get("userAgent") or {}
    sec = item.get("securityContext") or {}
    body: dict[str, Any] = {
        "TimeGenerated": item.get("published"),
        "UserPrincipalName": _okta_user(item.get("actor") or {}),
        "IPAddress": client.get("ipAddress"),
        "SessionId": (item.get("authenticationContext") or {}).get("externalSessionId"),
        "AutonomousSystemNumber": sec.get("asNumber"),
        "LocationDetails": {"countryOrRegion": geo.get("country"), "city": geo.get("city")},
        "UserAgent": ua.get("rawUserAgent"),
        "AppDisplayName": "Okta",
    }
    device = item.get("device")
    dev: dict[str, Any] = {"operatingSystem": ua.get("os"), "browser": ua.get("browser")}
    if isinstance(device, dict):  # only Okta FastPass / device-assurance events carry a device
        dev["deviceId"] = device.get("id")
        if "managed" in device:
            dev["isManaged"] = bool(device.get("managed"))
    body["DeviceDetail"] = dev
    return body


def _okta_target_user(item: dict[str, Any]) -> str | None:
    for t in item.get("target") or []:
        if isinstance(t, dict) and t.get("type") == "User":
            return t.get("alternateId")
    return None


def _okta_audit(item: dict[str, Any], op: str, targets: list[dict[str, Any]]) -> Row:
    return (
        "AuditLogs",
        {
            "TimeGenerated": item.get("published"),
            "OperationName": op,
            "InitiatedBy": {"user": {"userPrincipalName": _okta_user(item.get("actor") or {})}},
            "TargetResources": targets,
            "Result": (item.get("outcome") or {}).get("result"),
        },
    )


def okta_rows(item: dict[str, Any]) -> list[Row]:
    et = str(item.get("eventType") or "")
    outcome = item.get("outcome") or {}
    result = str(outcome.get("result") or "").upper()
    reason = str(outcome.get("reason") or "").upper().replace(" ", "_")
    actor = _okta_user(item.get("actor") or {})

    if et == "user.session.start":
        body = _okta_signin_base(item)
        if result in _OKTA_OK:
            body["ResultType"] = 0
        elif any(r in reason for r in _OKTA_BAD_PASSWORD):
            body["ResultType"] = 50126
        else:
            body["ResultType"] = 1
        return [("SigninLogs", body)]
    if et == "user.authentication.auth_via_mfa":
        body = _okta_signin_base(item)
        if result in _OKTA_OK:
            body["ResultType"] = 0
            body["MfaDetail"] = {"authMethod": _okta_factor(item)}
        else:
            body["ResultType"] = 500121
        return [("SigninLogs", body)]
    if et in ("system.push.send_factor_verify_push", "user.mfa.okta_verify.deny_push"):
        body = _okta_signin_base(item)
        body["ResultType"] = 500121
        return [("SigninLogs", body)]
    if et == "user.authentication.sso":
        return [("AADNonInteractiveUserSignInLogs", _okta_signin_base(item))]
    if et == "app.oauth2.as.token.grant":
        debug = (item.get("debugContext") or {}).get("debugData") or {}
        if "device_code" in str(debug.get("grantType") or ""):
            body = _okta_signin_base(item)
            body["AuthenticationProtocol"] = "deviceCode"
            body["ResultType"] = 0 if result in _OKTA_OK else 1
            return [("SigninLogs", body)]
        return []
    if et == "user.account.reset_password":
        return [_okta_audit(item, "Reset password (by admin)", _okta_targets(item))]
    if et == "user.mfa.factor.reset_all":
        return [_okta_audit(item, "Reset user MFA methods", _okta_targets(item))]
    if et == "user.mfa.factor.activate":
        return [
            _okta_audit(
                item,
                "User registered security info",
                [{"userPrincipalName": actor, "displayName": _okta_factor(item)}],
            )
        ]
    if et == "app.oauth2.as.consent.grant":
        debug = (item.get("debugContext") or {}).get("debugData") or {}
        scopes = debug.get("grantedScopes") or debug.get("requestedScopes") or ""
        app = next(
            (
                t.get("displayName")
                for t in item.get("target") or []
                if t.get("type") == "AppInstance"
            ),
            None,
        )
        return [
            _okta_audit(
                item,
                "Consent to application",
                [{"displayName": app, "modifiedProperties": str(scopes).replace(",", " ")}],
            )
        ]
    return []


def _okta_targets(item: dict[str, Any]) -> list[dict[str, Any]]:
    upn = _okta_target_user(item)
    return [{"userPrincipalName": upn}] if upn else []


# --- Google Workspace ---------------------------------------------------------


def is_google(item: dict[str, Any]) -> bool:
    ident = item.get("id")
    return isinstance(ident, dict) and "applicationName" in ident and "events" in item


def _params(event: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for p in event.get("parameters") or []:
        if not isinstance(p, dict) or "name" not in p:
            continue
        for k in ("value", "boolValue", "intValue", "multiValue"):
            if k in p:
                out[p["name"]] = p[k]
                break
    return out


_GOOGLE_PHONE = ("idv_preregistered_phone", "phone", "sms")


def _google_method(methods: Any) -> str:
    vals = methods if isinstance(methods, list) else [methods] if methods else []
    text = " ".join(str(v) for v in vals)
    # Google's SMS / voice code challenge is "idv_preregistered_phone": name it as SMS so the
    # SIM-swap detection, which looks for SMS-satisfied sign-ins, can see it.
    return f"sms ({text})" if any(h in text.lower() for h in _GOOGLE_PHONE) else text


def google_rows(item: dict[str, Any]) -> list[Row]:
    app = str(item["id"].get("applicationName") or "")
    when = item["id"].get("time")
    actor = (item.get("actor") or {}).get("email")
    net = item.get("networkInfo") or {}
    asns = net.get("ipAsn") or []
    rows: list[Row] = []
    for ev in item.get("events") or []:
        if not isinstance(ev, dict):
            continue
        name = str(ev.get("name") or "")
        p = _params(ev)

        def signin(result: int, _p: dict[str, Any] = p) -> dict[str, Any]:
            body: dict[str, Any] = {
                "TimeGenerated": when,
                "UserPrincipalName": actor,
                "IPAddress": item.get("ipAddress"),
                "ResultType": result,
                "AppDisplayName": "Google Workspace",
                "LocationDetails": {"countryOrRegion": net.get("regionCode")},
            }
            if asns:
                body["AutonomousSystemNumber"] = asns[0]
            methods = _p.get("login_challenge_method")
            if methods and result == 0:
                body["MfaDetail"] = {"authMethod": _google_method(methods)}
            return body

        def audit(op: str, targets: list[dict[str, Any]]) -> Row:
            return (
                "AuditLogs",
                {
                    "TimeGenerated": when,
                    "OperationName": op,
                    "InitiatedBy": {"user": {"userPrincipalName": actor}},
                    "TargetResources": targets,
                },
            )

        if app == "login":
            if name == "login_success":
                rows.append(("SigninLogs", signin(0)))
            elif name == "login_failure":
                bad_pw = "invalid_password" in str(p.get("login_failure_type") or "")
                rows.append(("SigninLogs", signin(50126 if bad_pw else 1)))
            elif name == "login_challenge":
                status = str(p.get("login_challenge_status") or "").lower()
                if "fail" in status:
                    rows.append(("SigninLogs", signin(500121)))
        elif app == "admin":
            target = p.get("USER_EMAIL")
            if name == "CHANGE_PASSWORD" and target:
                rows.append(audit("Reset password (by admin)", [{"userPrincipalName": target}]))
            elif name == "UNENROLL_USER_FROM_STRONG_AUTH" and target:
                rows.append(audit("Reset user MFA methods", [{"userPrincipalName": target}]))
        elif app == "user_accounts":
            if name in ("2sv_enroll", "recovery_phone_edit", "titanium_enroll"):
                label = "phone (recovery)" if name == "recovery_phone_edit" else name
                rows.append(
                    audit(
                        "User registered security info",
                        [{"userPrincipalName": actor, "displayName": label}],
                    )
                )
        elif app == "token" and name == "authorize":
            scopes = p.get("scope") or []
            scope_text = " ".join(scopes) if isinstance(scopes, list) else str(scopes)
            rows.append(
                audit(
                    "Consent to application",
                    [{"displayName": p.get("app_name"), "modifiedProperties": scope_text}],
                )
            )
    return rows
