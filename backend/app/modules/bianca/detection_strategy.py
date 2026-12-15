"""ATT&CK v18-style Detection Strategies, derived from Jackal's detection catalog.

ATT&CK v18 (October 2025) replaced each technique's free-text "Detection" note with structured
**Detection Strategy** objects. A strategy states *how* to detect a technique and references one or
more **Analytics**; each analytic names the **log sources / data components** it reads, the
**platforms** it applies to, its detection **logic**, and its **mutable elements** — the parts an
analyst must tune to their own environment (allowlists, protected names, thresholds).

Jackal already authors detection content once (as Sigma, with multi-SIEM translations) in
``fixtures/detection_catalog.json``. This module projects that content into the v18 shape without
authoring anything new: the Sigma ``logsource`` becomes the analytic's log-source references and
platforms, and the raw ``{{placeholders}}`` and numeric thresholds in the un-rendered rule become
the analytic's mutable elements. Techniques detected out-of-band (exposure monitoring,
honeytokens) are projected as non-log-based analytics so the strategy is still complete.
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel

from app.modules.bianca.catalog import CatalogTechnique, DetectionCatalog, load_catalog

PLACEHOLDER = re.compile(r"\{\{\s*(\w+)\s*\}\}")
NUMERIC_MODIFIERS = {"lt": "less than", "lte": "at most", "gt": "greater than", "gte": "at least"}

# How each Sigma logsource maps to an ATT&CK data component, a concrete log-source name/channel,
# and the platform(s) the analytic covers. A logsource not listed falls back to a generic entry.
LOG_SOURCES: dict[tuple[str, str, str], dict[str, str]] = {
    ("windows", "process_creation", ""): {
        "data_component": "Process Creation",
        "name": "sysmon",
        "channel": "1",
        "platform": "Windows",
    },
    ("", "proxy", ""): {
        "data_component": "Network Traffic Content",
        "name": "proxy",
        "channel": "access",
        "platform": "Network",
    },
    ("email_gateway", "", ""): {
        "data_component": "Application Log Content",
        "name": "email_gateway",
        "channel": "message",
        "platform": "Office Suite",
    },
    ("azure", "", "signinlogs"): {
        "data_component": "Logon Session Creation",
        "name": "azure",
        "channel": "SigninLogs",
        "platform": "Identity Provider",
    },
    ("azure", "", "auditlogs"): {
        "data_component": "User Account Modification",
        "name": "azure",
        "channel": "AuditLogs",
        "platform": "Identity Provider",
    },
}

# Guidance for the mutable elements Jackal's rules expose, keyed by placeholder name.
MUTABLE_GUIDANCE: dict[str, str] = {
    "vip_names": "Protected / VIP display names to watch for in the lure — your own roster.",
    "org_domains": "Your legitimate sender domains; an allowlist to suppress internal mail.",
    "landing_path": "Simulation landing path — in a live hunt, replace with your campaign's "
    "indicators of compromise.",
    "org_name": "Your organisation's name as it appears in lures.",
}


class MutableElement(BaseModel):
    """A part of an analytic an analyst must tune to their environment before deploying it."""

    field: str
    kind: str  # "selector" (an allowlist / watchlist) or "threshold" (a numeric cut-off)
    guidance: str
    current: str | None = None  # the catalog's default, for thresholds


class LogSourceRef(BaseModel):
    data_component: str
    name: str
    channel: str


class Analytic(BaseModel):
    id: str
    name: str
    platforms: list[str]
    log_based: bool
    log_sources: list[LogSourceRef]
    logic: str
    sigma_title: str | None = None
    mutable_elements: list[MutableElement]


class DetectionStrategy(BaseModel):
    id: str
    attack_id: str
    technique: str
    tactic: str
    name: str
    detectability: str
    awareness_lesson: str
    analytics: list[Analytic]


def _log_source(logsource: dict[str, Any]) -> dict[str, str]:
    key = (
        str(logsource.get("product", "")),
        str(logsource.get("category", "")),
        str(logsource.get("service", "")),
    )
    # Pick the entry whose every stated (non-empty) dimension matches the rule's logsource, so a
    # product shared by two services (e.g. azure signinlogs vs auditlogs) resolves to the right one.
    for mk, meta in LOG_SOURCES.items():
        if any(mk) and all((not dim) or dim == key[i] for i, dim in enumerate(mk)):
            return meta
    label = next((v for v in key if v), "unknown")
    return {
        "data_component": "Application Log Content",
        "name": label,
        "channel": "default",
        "platform": "Unknown",
    }


def _mutable_elements(detection: dict[str, Any]) -> list[MutableElement]:
    elements: dict[str, MutableElement] = {}

    def walk(value: Any, field_hint: str = "") -> None:
        if isinstance(value, str):
            for m in PLACEHOLDER.finditer(value):
                name = m.group(1)
                elements.setdefault(
                    name,
                    MutableElement(
                        field=name,
                        kind="selector",
                        guidance=MUTABLE_GUIDANCE.get(
                            name, "Engagement-specific value — tune to your environment."
                        ),
                    ),
                )
        elif isinstance(value, list):
            for v in value:
                walk(v, field_hint)
        elif isinstance(value, dict):
            for k, v in value.items():
                walk(v, str(k))

    for sel in detection.values():
        if not isinstance(sel, dict):
            continue
        for key, val in sel.items():
            field, _, mod = str(key).partition("|")
            if (
                mod in NUMERIC_MODIFIERS
                and isinstance(val, (int, float))
                and not isinstance(val, bool)
            ):
                elements.setdefault(
                    field,
                    MutableElement(
                        field=field,
                        kind="threshold",
                        guidance=f"Numeric threshold ({NUMERIC_MODIFIERS[mod]} {val}) — tune to "
                        "your tolerance for false positives.",
                        current=str(val),
                    ),
                )
    walk(detection)
    return list(elements.values())


def strategy_for(t: CatalogTechnique) -> DetectionStrategy:
    if t.sigma_rule is not None:
        ls = _log_source(t.sigma_rule.logsource)
        analytic = Analytic(
            id=f"AN-{t.attack_id}",
            name=f"{t.name} — {ls['data_component']}",
            platforms=[ls["platform"]],
            log_based=True,
            log_sources=[
                LogSourceRef(
                    data_component=ls["data_component"], name=ls["name"], channel=ls["channel"]
                )
            ],
            logic=t.sigma_rule.description
            or f"Sigma selection '{t.sigma_rule.detection.get('condition', '')}'. "
            "Rendered to KQL, SPL, Lucene and ES|QL by the Translator.",
            sigma_title=t.sigma_rule.title,
            mutable_elements=_mutable_elements(t.sigma_rule.detection),
        )
    else:
        analytic = Analytic(
            id=f"AN-{t.attack_id}",
            name=f"{t.name} — out-of-band",
            platforms=["Threat intel / exposure monitoring"],
            log_based=False,
            log_sources=[
                LogSourceRef(data_component=line, name="out-of-band", channel="n/a")
                for line in t.expected_telemetry
            ],
            logic=t.sigma_note or "Detected out-of-band rather than from internal logs.",
            sigma_title=None,
            mutable_elements=[],
        )
    return DetectionStrategy(
        id=f"DS-{t.attack_id}",
        attack_id=t.attack_id,
        technique=t.name,
        tactic=t.tactic,
        name=f"Detect {t.name}",
        detectability=t.detectability,
        awareness_lesson=t.awareness_lesson,
        analytics=[analytic],
    )


def load_strategies(catalog: DetectionCatalog | None = None) -> list[DetectionStrategy]:
    cat = catalog or load_catalog()
    return [strategy_for(t) for t in cat.techniques]


def strategy_by_id(attack_id: str) -> DetectionStrategy | None:
    cat = load_catalog()
    t = cat.by_id().get(attack_id)
    return strategy_for(t) if t is not None else None
