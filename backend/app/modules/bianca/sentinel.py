"""Microsoft Sentinel analytics rules — the identity detections, ready to import into a workspace.

The Sigma pack hands a detection engineer rules to convert; a Sentinel team wants something it can
deploy. This module renders every identity detection that carries a `sentinel` block as a
scheduled analytics rule, and bundles them into one ARM template (`azuredeploy.json`) that
`az deployment group create` or the portal's "Deploy a custom template" accepts as is.

What is decided here rather than left to the reader:

- **Schedule.** Every rule runs hourly. Its look-back is the widest `ago()` window in its query,
  so a 24-hour hunt runs hourly over 24 hours, and incident grouping folds the overlapping
  alerts into one incident per entity set.
- **Sentinel's 14-day ceiling.** A scheduled rule can look back at most 14 days. Baselines written
  as `ago(30d)` are shortened to `ago(14d)` in the exported query, and the rule says so.
- **Placeholders.** A query that still needs tenant input (the hosting-ASN watchlist) is filled
  from settings. If only the synthetic stand-in ASN is configured, the rule ships disabled with
  a note, rather than enabled and matching nothing real.
- **Entities.** Each rule maps its account and IP columns, so incidents link to the user and the
  address. Every mapped column must be one the query outputs (pinned by tests).
- **ARM expressions.** A string that begins with `[` is an ARM template expression, so literal
  text that starts with one is escaped as `[[`.

Rule ids are UUIDv5 of the detection id, so redeploying updates the rule instead of adding one.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass
from typing import Any

from app.core.config import get_settings
from app.modules.bianca import identity, testfire

API_VERSION = "2023-02-01"
FREQUENCY = "PT1H"
MAX_LOOKBACK_DAYS = 14
# Sentinel groups alerts into one incident over at most seven days.
MAX_GROUPING_SECONDS = 7 * 86400
RULE_NAMESPACE = uuid.UUID("6f1c1a52-7c2a-4c5b-9a59-1d2f3e4a5b6c")
# RFC 6996 private-use ASNs: the synthetic fixtures' stand-in "hosting" ASN lives here.
_PRIVATE_ASNS = range(64512, 65535)

# Sentinel's tactic names, keyed by ATT&CK technique (parent id).
TACTICS: dict[str, str] = {
    "T1557": "CredentialAccess",
    "T1550": "DefenseEvasion",
    "T1528": "CredentialAccess",
    "T1078": "InitialAccess",
    "T1114": "Collection",
    "T1098": "Persistence",
    "T1110": "CredentialAccess",
    "T1621": "CredentialAccess",
}
# Techniques from the ATT&CK Mobile matrix, which Sentinel's enterprise tactics can't carry.
MOBILE_ONLY = frozenset({"T1451"})

_AGO = re.compile(r"ago\((\d+)([mhd])\)")
_UNIT_SECONDS = {"m": 60, "h": 3600, "d": 86400}


class SentinelExportError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    detection_id: str
    rule_id: str
    enabled: bool
    notes: tuple[str, ...]
    properties: dict[str, Any]


def iso_duration(seconds: int) -> str:
    if seconds % 86400 == 0:
        return f"P{seconds // 86400}D"
    if seconds % 3600 == 0:
        return f"PT{seconds // 3600}H"
    return f"PT{seconds // 60}M"


def parse_duration(text: str) -> int:
    m = re.fullmatch(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?", text)
    if not m or not any(m.groups()):
        raise SentinelExportError(f"not an ISO 8601 duration Jackal reads: {text!r}")
    d, h, mins = (int(g or 0) for g in m.groups())
    return d * 86400 + h * 3600 + mins * 60


def lookback_seconds(query: str) -> int:
    return max((int(n) * _UNIT_SECONDS[u] for n, u in _AGO.findall(query)), default=0)


def output_columns(query: str) -> set[str]:
    """The columns the query's last statement outputs, from its final project or summarize.
    Deliberately simple: it reads the shapes the bundled queries use, and tests pin them."""
    last = query.split(";")[-1]
    stages = [s.strip() for s in re.split(r"\n\s*\|", last)]
    for stage in reversed(stages):
        if stage.startswith("project "):
            return {_column(c) for c in _split_top(stage[len("project ") :])}
        if stage.startswith("summarize "):
            body = stage[len("summarize ") :]
            aggs, _, by = body.partition(" by ")
            cols = {_column(c) for c in _split_top(aggs) if "=" in c}
            return cols | {_column(c) for c in _split_top(by) if not c.strip().startswith("bin(")}
    raise SentinelExportError("query has no final project or summarize to map entities from")


def _split_top(text: str) -> list[str]:
    out: list[str] = []
    depth, cur = 0, ""
    for ch in text:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    return [c.strip() for c in out + [cur] if c.strip()]


def _column(expr: str) -> str:
    return expr.split("=", 1)[0].strip()


def _arm_literal(value: Any) -> Any:
    if isinstance(value, str) and value.startswith("["):
        return "[" + value
    if isinstance(value, list):
        return [_arm_literal(v) for v in value]
    if isinstance(value, dict):
        return {k: _arm_literal(v) for k, v in value.items()}
    return value


def _hosting_asns(query: str, notes: list[str]) -> tuple[str, bool]:
    if "<hosting_asns>" not in query:
        return query, True
    asns = [a for a in get_settings().hosting_asns if a not in _PRIVATE_ASNS]
    if not asns:
        notes.append(
            "Disabled: set JACKAL_HOSTING_ASNS to your hosting/VPS ASN watchlist and re-export."
        )
        return query.replace("<hosting_asns>", "0"), False
    return query.replace("<hosting_asns>", ", ".join(str(a) for a in sorted(asns))), True


def _techniques(detection_id: str) -> tuple[list[str], list[str]]:
    parents = sorted(
        {t.split(".")[0] for t in testfire.technique_map().get(detection_id, [])} - MOBILE_ONLY
    )
    missing = [t for t in parents if t not in TACTICS]
    if missing:
        raise SentinelExportError(f"{detection_id}: no Sentinel tactic for {missing}")
    return sorted({TACTICS[t] for t in parents}), parents


def build_rule(det: identity.IdentityDetection) -> Rule:
    spec = det.sentinel
    if spec is None:
        raise SentinelExportError(f"{det.id} has no sentinel block")
    notes: list[str] = []
    query, enabled = _hosting_asns(det.kql_text, notes)
    max_s = MAX_LOOKBACK_DAYS * 86400

    def clamp(m: re.Match[str]) -> str:
        seconds = int(m.group(1)) * _UNIT_SECONDS[m.group(2)]
        if seconds <= max_s:
            return m.group(0)
        notes.append(
            f"Baseline shortened from ago({m.group(1)}{m.group(2)}) to ago({MAX_LOOKBACK_DAYS}d):"
            " Sentinel scheduled rules look back at most 14 days."
        )
        return f"ago({MAX_LOOKBACK_DAYS}d)"

    query = _AGO.sub(clamp, query)
    period_s = (
        parse_duration(spec.query_period) if spec.query_period else lookback_seconds(query) or 3600
    )
    if not 3600 <= period_s <= max_s:
        raise SentinelExportError(f"{det.id}: query period must be 1 hour to 14 days")
    period = iso_duration(period_s)

    columns = output_columns(query)
    unmapped = [c for c in spec.entities.values() if c not in columns]
    if unmapped:
        raise SentinelExportError(f"{det.id}: entity columns {unmapped} aren't in the output")
    tactics, techniques = _techniques(det.id)
    identifier = {"Account": "FullName", "IP": "Address"}
    description = det.summary
    if det.response:
        description += f"\n\nResponse: {det.response}"
    description += f"\n\nJackal detection {det.id}."
    if notes:
        description += " " + " ".join(notes)
    properties = {
        "displayName": f"Jackal - {det.name}",
        "description": description,
        "severity": spec.severity,
        "enabled": enabled,
        "query": query,
        "queryFrequency": FREQUENCY,
        "queryPeriod": period,
        "triggerOperator": "GreaterThan",
        "triggerThreshold": 0,
        "suppressionDuration": "PT5H",
        "suppressionEnabled": False,
        "tactics": tactics,
        "techniques": techniques,
        "entityMappings": [
            {
                "entityType": kind,
                "fieldMappings": [{"identifier": identifier[kind], "columnName": column}],
            }
            for kind, column in sorted(spec.entities.items())
        ],
        "incidentConfiguration": {
            "createIncident": True,
            "groupingConfiguration": {
                "enabled": True,
                "reopenClosedIncident": False,
                "lookbackDuration": iso_duration(min(period_s, MAX_GROUPING_SECONDS)),
                "matchingMethod": "AllEntities",
            },
        },
        "eventGroupingSettings": {"aggregationKind": "AlertPerResult"},
    }
    rule_id = str(uuid.uuid5(RULE_NAMESPACE, det.id))
    return Rule(det.id, rule_id, enabled, tuple(notes), _arm_literal(properties))


def rules() -> list[Rule]:
    return [build_rule(d) for d in identity.load_detections().detections if d.sentinel is not None]


def arm_template(built: list[Rule]) -> dict[str, Any]:
    return {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/"
        "deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "parameters": {
            "workspace": {
                "type": "string",
                "metadata": {"description": "The Log Analytics workspace Sentinel runs on."},
            }
        },
        "resources": [
            {
                "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
                "apiVersion": API_VERSION,
                "name": f"[concat(parameters('workspace'), '/Microsoft.SecurityInsights/', "
                f"'{r.rule_id}')]",
                "kind": "Scheduled",
                "properties": r.properties,
            }
            for r in built
        ],
    }


def files() -> dict[str, str]:
    """pack path -> text: the bundled template, one template per rule, and a manifest."""
    built = rules()
    out = {"sentinel/azuredeploy.json": json.dumps(arm_template(built), indent=1) + "\n"}
    for r in built:
        out[f"sentinel/rules/{r.detection_id}.json"] = json.dumps(arm_template([r]), indent=1)
        out[f"sentinel/rules/{r.detection_id}.json"] += "\n"
    out["sentinel/rules.json"] = (
        json.dumps(
            [
                {
                    "detection_id": r.detection_id,
                    "rule_id": r.rule_id,
                    "enabled": r.enabled,
                    "severity": r.properties["severity"],
                    "query_period": r.properties["queryPeriod"],
                    "notes": list(r.notes),
                }
                for r in built
            ],
            indent=1,
        )
        + "\n"
    )
    return out
