"""Naive reference implementations of the identity evaluators (the original O(n^2) versions).

Kept only for tests: the production evaluators in app.modules.bianca.identity were rewritten for
volume (sliding windows, bisect, per-user indexes) and must return exactly what these return.
"""

# ruff: noqa
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from app.modules.bianca.identity import (
    _MFA_DENIED,
    _MOBILE_OS,
    _PHONE_METHOD_HINTS,
    _REGISTER_OP,
    _RESET_OPS,
    _WRONG_PASSWORD,
    EvalContext,
    LogRecord,
    _table,
    _ts,
)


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


def _reset_then_register(
    records: list[LogRecord], ctx: EvalContext
) -> list[tuple[LogRecord, LogRecord]]:
    """(reset, registration) pairs: a user registers a new method within an hour of a reset."""
    audit = _table(records, "AuditLogs")
    resets = [r for r in audit if r.get("OperationName") in _RESET_OPS]
    pairs = []
    for reg in (r for r in audit if r.get("OperationName") == _REGISTER_OP):
        user = reg.get("InitiatedBy", "user", "userPrincipalName")
        t_reg = _ts(reg.get("TimeGenerated"))
        for reset in resets:
            targets = {t.get("userPrincipalName") for t in reset.get("TargetResources") or []}
            delta = (t_reg - _ts(reset.get("TimeGenerated"))).total_seconds()
            if user in targets and 0 <= delta <= ctx.reset_window_s:
                pairs.append((reset, reg))
    return pairs


def _mfa_reset_register(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    return {
        key for pair in _reset_then_register(records, ctx) for key in (pair[0].key, pair[1].key)
    }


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
    for upn, t_reg, reg in phone_regs:
        mine = [s for s in signins if s.get("UserPrincipalName") == upn]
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


def _signin_after_reset(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    """A successful sign-in from a never-seen IP within two hours of a reset-and-register."""
    signins = _table(records, "SigninLogs")
    fired = set()
    for reset, reg in _reset_then_register(records, ctx):
        user = reg.get("InitiatedBy", "user", "userPrincipalName")
        t_reset, t_reg = _ts(reset.get("TimeGenerated")), _ts(reg.get("TimeGenerated"))
        mine = [s for s in signins if s.get("UserPrincipalName") == user]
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


def _bursts(rows: list[LogRecord], window_s: int) -> Iterable[list[LogRecord]]:
    """Every maximal run of rows (sorted by time) that starts at a row and fits in the window."""
    rows = sorted(rows, key=lambda r: _ts(r.get("TimeGenerated")))
    for i, first in enumerate(rows):
        t0 = _ts(first.get("TimeGenerated"))
        yield [
            r for r in rows[i:] if (_ts(r.get("TimeGenerated")) - t0).total_seconds() <= window_s
        ]


def _password_spray(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    """One IP fails password sign-in for five or more distinct users within fifteen minutes."""
    by_ip: dict[Any, list[LogRecord]] = defaultdict(list)
    for r in _table(records, "SigninLogs"):
        if r.get("ResultType") == _WRONG_PASSWORD:
            by_ip[r.get("IPAddress")].append(r)
    fired: set[str] = set()
    for rows in by_ip.values():
        for burst in _bursts(rows, ctx.spray_window_s):
            if len({r.get("UserPrincipalName") for r in burst}) >= ctx.spray_users:
                fired |= {r.key for r in burst}
    return fired


def _mfa_fatigue(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    """Five or more denied or unanswered MFA prompts for one user within ten minutes."""
    by_user: dict[Any, list[LogRecord]] = defaultdict(list)
    for r in _table(records, "SigninLogs"):
        if r.get("ResultType") == _MFA_DENIED:
            by_user[r.get("UserPrincipalName")].append(r)
    fired: set[str] = set()
    for rows in by_user.values():
        for burst in _bursts(rows, ctx.fatigue_window_s):
            if len(burst) >= ctx.fatigue_prompts:
                fired |= {r.key for r in burst}
    return fired


def _mfa_fatigue_accept(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    """A success from the IP that caused 3+ denied prompts for the user in the prior 15 minutes."""
    signins = _table(records, "SigninLogs")
    fired = set()
    for ok in (r for r in signins if r.get("ResultType") == 0):
        t_ok = _ts(ok.get("TimeGenerated"))
        denied = [
            r
            for r in signins
            if r.get("ResultType") == _MFA_DENIED
            and r.get("UserPrincipalName") == ok.get("UserPrincipalName")
            and r.get("IPAddress") == ok.get("IPAddress")
            and 0 < (t_ok - _ts(r.get("TimeGenerated"))).total_seconds() <= ctx.accept_window_s
        ]
        if len(denied) >= ctx.accept_min_denied:
            fired.add(ok.key)
    return fired


def _quishing_mobile(records: list[LogRecord], ctx: EvalContext) -> set[str]:
    """A managed-device user's first successful sign-in from an unmanaged iOS/Android browser."""
    signins = sorted(_table(records, "SigninLogs"), key=lambda r: _ts(r.get("TimeGenerated")))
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


REFERENCE = {
    "det-token-replay": _token_replay,
    "det-mfa-reset-register": _mfa_reset_register,
    "det-signin-after-reset": _signin_after_reset,
    "det-sim-swap": _sim_swap,
    "det-password-spray": _password_spray,
    "det-mfa-fatigue": _mfa_fatigue,
    "det-mfa-fatigue-accept": _mfa_fatigue_accept,
    "det-quishing-mobile": _quishing_mobile,
}
