"""Serialize a catalog Sigma rule object to YAML for a specific campaign, and validate it.

The catalog's `detection` fields may contain `{{placeholders}}` (e.g. `{{landing_path}}`); these
are filled from engagement context. Unknown placeholders are left in place so the analyst can
see what still needs tuning.
"""

from __future__ import annotations

import re
import uuid
from datetime import date
from typing import Any

import yaml

from app.modules.bianca.catalog import SigmaRuleSpec

PLACEHOLDER = re.compile(r"\{\{\s*(\w+)\s*\}\}")
_NAMESPACE = uuid.UUID("6b1f3c2e-2f0a-4d9a-9a51-6a61636b616c")  # stable namespace for rule ids


class SigmaValidationError(ValueError):
    pass


def _fill(value: Any, context: dict[str, Any]) -> Any:
    if isinstance(value, str):
        whole = PLACEHOLDER.fullmatch(value.strip())
        if whole and whole.group(1) in context:
            return context[whole.group(1)]  # may expand to a list, e.g. vip_names
        return PLACEHOLDER.sub(
            lambda m: str(context[m.group(1)]) if m.group(1) in context else m.group(0), value
        )
    if isinstance(value, list):
        return [_fill(v, context) for v in value]
    if isinstance(value, dict):
        return {k: _fill(v, context) for k, v in value.items()}
    return value


def rule_id(scope: int | str, attack_id: str) -> str:
    """Stable rule id per scope (a campaign id, or "identity:<detection id>") and technique."""
    return str(uuid.uuid5(_NAMESPACE, f"jackal:{scope}:{attack_id}"))


def to_sigma_document(
    spec: SigmaRuleSpec,
    *,
    attack_id: str,
    scope: int | str,
    context: dict[str, Any],
    today: date | None = None,
    source: str = "fixtures/detection_catalog.json",
) -> dict[str, Any]:
    body = spec.model_dump()
    doc: dict[str, Any] = {
        "title": body.pop("title"),
        "id": rule_id(scope, attack_id),
        "status": body.pop("status"),
        "description": body.pop("description"),
        "references": [f"https://attack.mitre.org/techniques/{attack_id.replace('.', '/')}/"],
        "author": f"Jackal (generated from {source})",
        "date": (today or date.today()).strftime("%Y-%m-%d"),
        "tags": body.pop("tags"),
        "logsource": body.pop("logsource"),
        "detection": _fill(body.pop("detection"), context),
        "level": body.pop("level"),
    }
    doc.update(body)  # any extra keys the catalog provides (e.g. falsepositives)
    return doc


def dump_yaml(doc: dict[str, Any]) -> str:
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, default_flow_style=False)


def validate_sigma_yaml(text: str) -> dict[str, Any]:
    """Parse the YAML and check the minimum Sigma structure. Raises on failure."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:  # pragma: no cover - safe_dump output always parses
        raise SigmaValidationError(f"invalid YAML: {exc}") from exc
    if not isinstance(doc, dict):
        raise SigmaValidationError("Sigma rule must be a mapping")
    for key in ("title", "id", "logsource", "detection", "level"):
        if key not in doc:
            raise SigmaValidationError(f"Sigma rule missing '{key}'")
    detection = doc["detection"]
    if not isinstance(detection, dict) or "condition" not in detection:
        raise SigmaValidationError("Sigma detection must be a mapping with a 'condition'")
    if not isinstance(doc["logsource"], dict) or not doc["logsource"]:
        raise SigmaValidationError("Sigma logsource must be a non-empty mapping")
    return doc


def render(
    spec: SigmaRuleSpec,
    *,
    attack_id: str,
    scope: int | str,
    context: dict[str, Any],
    source: str = "fixtures/detection_catalog.json",
) -> str:
    text = dump_yaml(
        to_sigma_document(spec, attack_id=attack_id, scope=scope, context=context, source=source)
    )
    validate_sigma_yaml(text)
    return text
