"""The Translator — Sigma rules converted to SIEM queries, with no new dependency.

Bianca's detections are authored once as Sigma. A SOC runs Microsoft Sentinel, Splunk or
Elastic, so each rule is translated into:

* **KQL** (Microsoft Sentinel / Defender),
* **SPL** (Splunk),
* **Lucene query string** (Elastic / OpenSearch),
* **ES|QL** (Elastic's piped query language).

Only the Sigma subset Jackal's catalog uses is supported: named selections (fields AND-ed, list
values OR-ed), the `contains`, `startswith`, `endswith`, `lt`, `lte`, `gt`, `gte` modifiers, and
conditions built from selection names with `and`, `or`, `not` and parentheses. Aggregation
conditions (`| count() by ...`) are reported as unsupported rather than guessed at.

The parsed condition is a small expression tree. `evaluate()` runs that same tree over a log
record, so tests can prove the translator reads each rule exactly as the Sigma matcher does.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import yaml
from pydantic import BaseModel

BACKENDS = ("kql", "splunk", "elastic", "esql")
NUMERIC = {"lt": "<", "lte": "<=", "gt": ">", "gte": ">="}
STRING_MODIFIERS = {"contains", "startswith", "endswith"}

# Where each Sigma logsource lives, and how its generic field names map, per backend. A rule
# whose logsource is not listed keeps Sigma's field names and a placeholder table/index.
KQL_TABLES = {
    ("azure", "signinlogs"): "SigninLogs",
    ("azure", "auditlogs"): "AuditLogs",
    ("windows", "process_creation"): "DeviceProcessEvents",
    ("", "proxy"): "CommonSecurityLog",
}
KQL_FIELDS = {
    "DeviceProcessEvents": {
        "Image": "FolderPath",
        "ParentImage": "InitiatingProcessFolderPath",
        "CommandLine": "ProcessCommandLine",
    },
    "CommonSecurityLog": {"c-uri": "RequestURL"},
}
SPLUNK_SOURCES = {
    ("azure", "signinlogs"): 'sourcetype="azure:monitor:aad" category=SignInLogs',
    ("azure", "auditlogs"): 'sourcetype="azure:monitor:aad" category=AuditLogs',
    (
        "windows",
        "process_creation",
    ): 'source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1',
    ("", "proxy"): "sourcetype=proxy",
}
ELASTIC_FIELDS = {
    ("windows", "process_creation"): {
        "Image": "process.executable",
        "ParentImage": "process.parent.executable",
        "CommandLine": "process.command_line",
    },
    ("", "proxy"): {"c-uri": "url.original"},
}
# ES|QL targets the same ECS fields as Lucene (ELASTIC_FIELDS), but needs a FROM index pattern.
ESQL_FROM = {
    ("azure", "signinlogs"): "logs-azure.signinlogs-*",
    ("azure", "auditlogs"): "logs-azure.auditlogs-*",
    ("windows", "process_creation"): "logs-endpoint.events.process-*",
    ("", "proxy"): "logs-network.proxy-*",
}


class TranslationUnsupported(ValueError):
    pass


# --- the expression tree -----------------------------------------------------------


@dataclass(frozen=True)
class Match:
    field: str
    modifier: str | None
    values: tuple[Any, ...]  # OR-ed


@dataclass(frozen=True)
class And:
    items: tuple[Node, ...]


@dataclass(frozen=True)
class Or:
    items: tuple[Node, ...]


@dataclass(frozen=True)
class Not:
    item: Node


Node = Match | And | Or | Not


def _selection(sel: dict[str, Any]) -> Node:
    matches: list[Node] = []
    for key, expected in sel.items():
        field, _, modifier = key.partition("|")
        mod = modifier or None
        if mod is not None and mod not in STRING_MODIFIERS and mod not in NUMERIC:
            raise TranslationUnsupported(f"modifier {mod!r}")
        values = tuple(expected) if isinstance(expected, list) else (expected,)
        matches.append(Match(field, mod, values))
    return matches[0] if len(matches) == 1 else And(tuple(matches))


class _Parser:
    def __init__(self, condition: str, selections: dict[str, Node]) -> None:
        if "|" in condition:
            raise TranslationUnsupported("aggregation conditions")
        self.tokens = re.findall(r"\(|\)|\w+", condition)
        self.selections, self.pos = selections, 0

    def parse(self) -> Node:
        node = self._or()
        if self.pos != len(self.tokens):
            raise TranslationUnsupported(f"trailing tokens {self.tokens[self.pos:]}")
        return node

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        tok = self._peek()
        if tok is None:
            raise TranslationUnsupported("unexpected end of condition")
        self.pos += 1
        return tok

    def _or(self) -> Node:
        items = [self._and()]
        while self._peek() == "or":
            self._take()
            items.append(self._and())
        return items[0] if len(items) == 1 else Or(tuple(items))

    def _and(self) -> Node:
        items = [self._not()]
        while self._peek() == "and":
            self._take()
            items.append(self._not())
        return items[0] if len(items) == 1 else And(tuple(items))

    def _not(self) -> Node:
        if self._peek() == "not":
            self._take()
            return Not(self._not())
        tok = self._take()
        if tok == "(":
            node = self._or()
            if self._take() != ")":
                raise TranslationUnsupported("unbalanced parentheses")
            return node
        if tok not in self.selections:
            raise TranslationUnsupported(f"unknown selection {tok!r}")
        return self.selections[tok]


def parse(rule: dict[str, Any]) -> Node:
    """Parse a rendered Sigma rule (a dict, placeholders already filled) into a tree."""
    detection = dict(rule.get("detection") or {})
    condition = str(detection.pop("condition", ""))
    detection.pop("timeframe", None)
    selections = {name: _selection(sel) for name, sel in detection.items()}
    return _Parser(condition, selections).parse()


# --- evaluation (for tests: the tree must agree with the Sigma matcher) -------------------


def _get(body: Any, field: str) -> list[Any]:
    """Same field lookup as the Sigma matcher: a top-level key, else the key in nested objects."""
    if isinstance(body, dict):
        if field in body:
            return [body[field]]
        return [v for child in body.values() for v in _get(child, field)]
    if isinstance(body, list):
        return [v for child in body for v in _get(child, field)]
    return []


def _value_matches(actual: Any, expected: Any, modifier: str | None) -> bool:
    if modifier in NUMERIC:
        try:
            a, e = float(actual), float(expected)
        except (TypeError, ValueError):
            return False
        return {"lt": a < e, "lte": a <= e, "gt": a > e, "gte": a >= e}[modifier]
    if modifier is None:
        if isinstance(actual, str) and isinstance(expected, str):
            return actual.lower() == expected.lower()
        return bool(actual == expected)
    sa, se = str(actual).lower(), str(expected).lower()
    checks = {"contains": se in sa, "startswith": sa.startswith(se), "endswith": sa.endswith(se)}
    return checks[modifier]


def evaluate(node: Node, body: dict[str, Any]) -> bool:
    if isinstance(node, Match):
        return any(
            _value_matches(a, e, node.modifier) for a in _get(body, node.field) for e in node.values
        )
    if isinstance(node, And):
        return all(evaluate(i, body) for i in node.items)
    if isinstance(node, Or):
        return any(evaluate(i, body) for i in node.items)
    return not evaluate(node.item, body)


# --- rendering ---------------------------------------------------------------------------


def _source_key(rule: dict[str, Any]) -> tuple[str, str]:
    ls = rule.get("logsource") or {}
    product = str(ls.get("product", "")).lower()
    second = str(ls.get("service") or ls.get("category") or "").lower()
    return product, second


def _lookup(table: dict[tuple[str, str], Any], key: tuple[str, str]) -> Any:
    product, second = key
    for candidate in (key, ("", second), (product, "")):
        if candidate in table:
            return table[candidate]
    return None


def _kql_str(v: Any) -> str:
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _render_kql(node: Node, fields: dict[str, str]) -> str:
    if isinstance(node, Match):
        f = fields.get(node.field, node.field)
        parts = []
        for v in node.values:
            if node.modifier in NUMERIC:
                parts.append(f"{f} {NUMERIC[node.modifier]} {v}")
            elif isinstance(v, bool):
                parts.append(f"{f} == {str(v).lower()}")
            elif isinstance(v, (int, float)):
                parts.append(f"{f} == {v}")
            elif node.modifier is None:
                parts.append(f"{f} =~ {_kql_str(v)}")
            else:
                parts.append(f"{f} {node.modifier} {_kql_str(v)}")
        return parts[0] if len(parts) == 1 else "(" + " or ".join(parts) + ")"
    if isinstance(node, And):
        return "(" + " and ".join(_render_kql(i, fields) for i in node.items) + ")"
    if isinstance(node, Or):
        return "(" + " or ".join(_render_kql(i, fields) for i in node.items) + ")"
    return f"not({_render_kql(node.item, fields)})"


def _spl_str(v: Any, modifier: str | None) -> str:
    s = str(v).replace("\\", "\\\\").replace('"', '\\"')
    if modifier == "contains":
        s = f"*{s}*"
    elif modifier == "startswith":
        s = f"{s}*"
    elif modifier == "endswith":
        s = f"*{s}"
    return f'"{s}"'


def _render_spl(node: Node) -> str:
    if isinstance(node, Match):
        parts = []
        for v in node.values:
            if node.modifier in NUMERIC:
                parts.append(f"{node.field}{NUMERIC[node.modifier]}{v}")
            elif isinstance(v, bool):
                parts.append(f'{node.field}="{str(v).lower()}"')
            else:
                parts.append(f"{node.field}={_spl_str(v, node.modifier)}")
        return parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")"
    if isinstance(node, And):
        return "(" + " ".join(_render_spl(i) for i in node.items) + ")"
    if isinstance(node, Or):
        return "(" + " OR ".join(_render_spl(i) for i in node.items) + ")"
    return f"NOT {_render_spl(node.item)}"


_LUCENE_SPECIAL = re.compile(r'([+\-=&|><!(){}\[\]^"~*?:\\/ ])')


def _lucene_term(v: Any, modifier: str | None) -> str:
    if modifier is None:
        return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'
    s = _LUCENE_SPECIAL.sub(r"\\\1", str(v))
    return {"contains": f"*{s}*", "startswith": f"{s}*", "endswith": f"*{s}"}[modifier]


def _render_lucene(node: Node, fields: dict[str, str]) -> str:
    if isinstance(node, Match):
        f = fields.get(node.field, node.field)
        parts = []
        for v in node.values:
            if node.modifier in NUMERIC:
                parts.append(f"{f}:{NUMERIC[node.modifier]}{v}")
            elif isinstance(v, bool):
                parts.append(f"{f}:{str(v).lower()}")
            elif isinstance(v, (int, float)) and node.modifier is None:
                parts.append(f"{f}:{v}")
            else:
                parts.append(f"{f}:{_lucene_term(v, node.modifier)}")
        return parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")"
    if isinstance(node, And):
        return "(" + " AND ".join(_render_lucene(i, fields) for i in node.items) + ")"
    if isinstance(node, Or):
        return "(" + " OR ".join(_render_lucene(i, fields) for i in node.items) + ")"
    return f"NOT {_render_lucene(node.item, fields)}"


def _esql_str(v: Any) -> str:
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _render_esql(node: Node, fields: dict[str, str]) -> str:
    if isinstance(node, Match):
        f = fields.get(node.field, node.field)
        parts = []
        for v in node.values:
            if node.modifier in NUMERIC:
                parts.append(f"{f} {NUMERIC[node.modifier]} {v}")
            elif isinstance(v, bool):
                parts.append(f"{f} == {str(v).lower()}")
            elif isinstance(v, (int, float)) and node.modifier is None:
                parts.append(f"{f} == {v}")
            elif node.modifier is None:
                # ES|QL == is case-sensitive; TO_LOWER mirrors the case-insensitive Sigma match.
                parts.append(f"TO_LOWER({f}) == {_esql_str(str(v).lower())}")
            elif node.modifier == "contains":
                parts.append(f"{f} LIKE {_esql_str('*' + str(v) + '*')}")
            elif node.modifier == "startswith":
                parts.append(f"STARTS_WITH({f}, {_esql_str(v)})")
            else:  # endswith
                parts.append(f"ENDS_WITH({f}, {_esql_str(v)})")
        return parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")"
    if isinstance(node, And):
        return "(" + " AND ".join(_render_esql(i, fields) for i in node.items) + ")"
    if isinstance(node, Or):
        return "(" + " OR ".join(_render_esql(i, fields) for i in node.items) + ")"
    return f"NOT ({_render_esql(node.item, fields)})"


def _strip_outer(expr: str) -> str:
    """Drop one redundant pair of outer parentheses for readability."""
    if not (expr.startswith("(") and expr.endswith(")")):
        return expr
    depth = 0
    for i, ch in enumerate(expr):
        depth += ch == "("
        depth -= ch == ")"
        if depth == 0 and i < len(expr) - 1:
            return expr
    return expr[1:-1]


class Translations(BaseModel):
    kql: str | None = None
    splunk: str | None = None
    elastic: str | None = None
    esql: str | None = None
    note: str | None = None  # why a rule could not be translated, or what to map


def translate(rule: dict[str, Any]) -> Translations:
    try:
        tree = parse(rule)
    except TranslationUnsupported as exc:
        return Translations(note=f"Not translated: {exc}. Use the Sigma rule with your backend.")
    key = _source_key(rule)
    table = _lookup(KQL_TABLES, key)
    kql_fields = KQL_FIELDS.get(table or "", {})
    kql_where = _strip_outer(_render_kql(tree, kql_fields))
    source = _lookup(SPLUNK_SOURCES, key)
    spl = _strip_outer(_render_spl(tree))
    ecs_fields = _lookup(ELASTIC_FIELDS, key) or {}
    lucene = _strip_outer(_render_lucene(tree, ecs_fields))
    esql_from = _lookup(ESQL_FROM, key)
    esql_where = _strip_outer(_render_esql(tree, ecs_fields))
    placeholders = [name for name, found in (("KQL", table), ("SPL", source)) if found is None]
    return Translations(
        kql=f"{table or '<YourTable>'}\n| where {kql_where}",
        splunk=f"search {source or 'index=<your_index>'} {spl}",
        elastic=lucene,
        esql=f"FROM {esql_from or 'logs-*'}\n| WHERE {esql_where}",
        note=(
            f"No standard {' or '.join(placeholders)} source for this logsource: replace the "
            "placeholder with yours. Field names are Sigma's; map them to your schema."
            if placeholders
            else None
        ),
    )


def from_yaml(text: str | None) -> Translations | None:
    """Translations for a rendered Sigma YAML document, or None when there is no rule."""
    if not text:
        return None
    return translate(yaml.safe_load(text))
