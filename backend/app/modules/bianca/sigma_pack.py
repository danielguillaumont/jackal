"""The Sigma pack — every Jackal detection as detection-as-code a SOC can drop into its repo.

Jackal's detection content lives in fixtures and was only visible one card at a time in the UI.
The pack exports all of it in the layout detection-engineering teams already use:

    rules/<tactic>/<attack id>_<slug>.yml   Sigma rules from the technique catalog
    rules/identity/<detection id>.yml        Sigma rules for the identity detections that have one;
                                             spray, MFA fatigue and reset-then-register are Sigma v2
                                             correlation rules (base rules + correlation, one
                                             multi-document file), executed and tested by Jackal
    queries/<same path>.{kql,spl,lucene,esql} the Translator's output for each Sigma rule
    queries/identity/<detection id>.production.kql   the hand-written production KQL for every
                                             identity detection (including the correlation /
                                             time-window ones Sigma can't express)
    tests/events.json, tests/expected.json   labelled synthetic events, and per identity
                                             detection the exact events it must fire on (it must
                                             stay quiet on the benign baseline)
    sentinel/azuredeploy.json                each Entra ID detection as a Microsoft Sentinel
                                             scheduled analytics rule, in one ARM template
                                             (sentinel/rules/ holds one template per rule)
    manifest.json                            per file: sha256; per rule: id, ATT&CK ids,
                                             placeholders still to tune
    README.md                                how to use it (sigma-cli, CI)

Rules keep their ``{{placeholders}}`` (landing paths, VIP names…): they are listed per rule in
the manifest as what to tune before deployment. Output is deterministic for a given date, so the
pack diffs cleanly when it is committed to a repo.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from datetime import date
from typing import Any

import yaml

from app.modules.bianca import correlation, identity, sentinel, sigma, testfire, translate
from app.modules.bianca.catalog import load_catalog
from app.modules.killchain.logstore import load_events

PACK_SCHEMA = "jackal.sigma_pack.v1"
_ZIP_TIME = (2026, 1, 1, 0, 0, 0)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60]


def _placeholders(text: str) -> list[str]:
    return sorted(set(sigma.PLACEHOLDER.findall(text)))


def _queries(base: str, rule_yaml: str) -> dict[str, str]:
    t = translate.from_yaml(rule_yaml)
    if t is None:
        return {}
    out = {}
    for ext, value in (("kql", t.kql), ("spl", t.splunk), ("lucene", t.elastic), ("esql", t.esql)):
        if value:
            out[f"queries/{base}.{ext}"] = value.rstrip() + "\n"
    return out


def correlation_yaml(
    detection_id: str, raw: dict[str, Any], attack_id: str, today: date
) -> tuple[str, str]:
    """A Sigma v2 correlation as one multi-document YAML: the base rules, then the correlation
    referencing them by name. Returns (text, correlation rule id)."""
    correlation.parse(raw)  # refuse to export a correlation Jackal can't execute
    stamp = {"author": "Jackal", "date": today.isoformat()}
    docs: list[dict[str, Any]] = []
    for base in raw["rules"]:
        doc = {
            "title": base["title"],
            "id": sigma.rule_id(f"identity:{detection_id}:{base['name']}", attack_id),
            "name": base["name"],
            **{k: v for k, v in base.items() if k not in ("title", "name")},
            **stamp,
        }
        sigma.validate_sigma_yaml(sigma.dump_yaml(doc))
        docs.append(doc)
    corr = raw["correlation"]
    corr_id = sigma.rule_id(f"identity:{detection_id}", attack_id)
    docs.append(
        {
            "title": corr["title"],
            "id": corr_id,
            **{k: v for k, v in corr.items() if k != "title"},
            **stamp,
        }
    )
    text = yaml.safe_dump_all(docs, sort_keys=False, allow_unicode=True, default_flow_style=False)
    return text, corr_id


def _note(rule_yaml: str) -> str | None:
    t = translate.from_yaml(rule_yaml)
    return t.note if t else None


def build(today: date | None = None) -> dict[str, str]:
    """path -> file text for the whole pack (manifest included)."""
    today = today or date.today()
    files: dict[str, str] = {}
    rules: list[dict[str, Any]] = []

    for tech in load_catalog().techniques:
        if tech.sigma_rule is None:
            continue
        doc = sigma.to_sigma_document(
            tech.sigma_rule, attack_id=tech.attack_id, scope="catalog", context={}, today=today
        )
        text = sigma.dump_yaml(doc)
        sigma.validate_sigma_yaml(text)
        base = f"{_slug(tech.tactic)}/{tech.attack_id}_{_slug(tech.name)}"
        files[f"rules/{base}.yml"] = text
        queries = _queries(base, text)
        files.update(queries)
        rules.append(
            {
                "path": f"rules/{base}.yml",
                "id": doc["id"],
                "title": doc["title"],
                "attack_ids": [tech.attack_id],
                "source": "fixtures/detection_catalog.json",
                "placeholders": _placeholders(text),
                "queries": sorted(queries),
                "translation_note": _note(text),
            }
        )

    events = load_events()
    techniques = testfire.technique_map()
    for det in identity.load_detections().detections:
        base = f"identity/{det.id}"
        rule_text = None
        if det.sigma_rule is not None:
            attack_id = (det.attack_ids or ["T0000"])[0]
            doc = sigma.to_sigma_document(
                det.sigma_rule,
                attack_id=attack_id,
                scope=f"identity:{det.id}",
                context={},
                today=today,
                source=det.source,
            )
            rule_text = sigma.dump_yaml(doc)
            sigma.validate_sigma_yaml(rule_text)
            files[f"rules/{base}.yml"] = rule_text
        correlation_type = None
        corr_id = None
        if det.sigma_correlation is not None:
            attack_id = techniques.get(det.id, ["T0000"])[0]
            corr_text, corr_id = correlation_yaml(det.id, det.sigma_correlation, attack_id, today)
            files[f"rules/{base}.yml"] = corr_text
            correlation_type = det.sigma_correlation["correlation"]["correlation"]["type"]
        files[f"queries/{base}.production.kql"] = det.kql_text.rstrip() + "\n"
        queries = _queries(base, rule_text) if rule_text else {}
        files.update(queries)

        rules.append(
            {
                "path": f"rules/{base}.yml" if (rule_text or correlation_type) else None,
                "id": (
                    sigma.rule_id(f"identity:{det.id}", (det.attack_ids or ["T0000"])[0])
                    if rule_text
                    else corr_id
                ),
                "correlation": correlation_type,
                "title": det.name,
                "detection_id": det.id,
                "attack_ids": techniques.get(det.id, det.attack_ids),
                "source": det.source,
                "production_query": f"queries/{base}.production.kql",
                "sigma_note": det.sigma_note,
                "placeholders": _placeholders(rule_text or ""),
                "queries": sorted(queries),
                "translation_note": _note(rule_text) if rule_text else None,
            }
        )

    # Test data: every synthetic event once, and what each identity detection must do with it.
    records = [identity.LogRecord(e.key, e.table, e.body) for e in events]
    baseline = [r for r, e in zip(records, events, strict=True) if e.label == "negative"]
    ctx = identity.EvalContext.from_settings()
    expected = {}
    for det in identity.load_detections().detections:
        fires = identity.evaluate(det.id, records, ctx)
        if fires is None:
            continue
        expected[det.id] = {
            "fires_on": sorted(fires),
            "quiet_on_baseline": not identity.evaluate(det.id, baseline, ctx),
        }
    files["tests/events.json"] = (
        json.dumps(
            [{"key": e.key, "table": e.table, "label": e.label, "event": e.body} for e in events],
            indent=1,
        )
        + "\n"
    )
    files["tests/expected.json"] = json.dumps(expected, indent=1) + "\n"
    files.update(sentinel.files())

    files["README.md"] = _readme(today, rules)
    manifest = {
        "schema": PACK_SCHEMA,
        "generated": today.isoformat(),
        "rules": rules,
        "files": {
            p: hashlib.sha256(t.encode("utf-8")).hexdigest() for p, t in sorted(files.items())
        },
    }
    files["manifest.json"] = json.dumps(manifest, indent=1) + "\n"
    return files


def _readme(today: date, rules: list[dict[str, Any]]) -> str:
    sigma_rules = sum(1 for r in rules if r["path"])
    tuned = [r for r in rules if r["placeholders"]]
    lines = [
        "# Jackal detection pack",
        "",
        f"Generated {today.isoformat()}. {sigma_rules} Sigma rules across {len(rules)} "
        "catalog and identity detections.",
        "",
        "- `rules/` Sigma rules. Convert with sigma-cli for your SIEM, for example "
        "`sigma convert -t splunk rules/` or `sigma convert -t kusto rules/` for Sentinel.",
        "- `queries/` Jackal's own translations (KQL, SPL, Lucene, ES|QL) and the production KQL "
        "for every identity detection, including the correlation rules Sigma cannot express.",
        "- `tests/` `events.json` holds labelled synthetic events; `expected.json` lists, per "
        "identity detection, the exact events it must fire on, and that it stays quiet on the "
        "benign baseline. Replay them through your pipeline as a regression test.",
        "- `sentinel/` Microsoft Sentinel analytics rules, ready to deploy: "
        "`az deployment group create -g <resource group> --template-file "
        "sentinel/azuredeploy.json --parameters workspace=<workspace name>`. Rules run hourly, "
        "map account and IP entities, and group repeats into one incident; "
        "`sentinel/rules.json` lists any rule shipped disabled and why.",
        "- `manifest.json` SHA-256 of every file, plus ATT&CK ids and open placeholders per rule.",
        "",
        "Validate an identity detection on real logs with `python scripts/test_fire.py <exports>`.",
        "",
    ]
    if tuned:
        lines += ["## Tune before deploying", ""]
        lines += [f"- `{r['path']}`: {', '.join(r['placeholders'])}" for r in tuned]
        lines.append("")
    return "\n".join(lines)


def to_zip(files: dict[str, str]) -> bytes:
    """A deterministic zip: sorted entries, fixed timestamps, so identical packs are identical."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(files):
            info = zipfile.ZipInfo(f"jackal-detections/{path}", date_time=_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, files[path])
    return buf.getvalue()
