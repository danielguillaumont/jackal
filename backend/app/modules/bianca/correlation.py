"""Sigma correlation rules (Sigma specification v2): parse and execute them over log records.

Single-event Sigma can't express the detections that matter most against identity attacks: a
spray is *many* failures from one IP, MFA fatigue is *many* prompts for one user, a help-desk
takeover is a reset *followed by* a new MFA registration. Until now Jackal shipped those as
hand-written KQL with "Sigma can't express this" notes. Sigma v2 can, with correlation rules:

    title: Password spray from one source
    correlation:
      type: value_count            # event_count | value_count | temporal | temporal_ordered
      rules: [failed_password]     # base rules, referenced by their `name`
      group-by: [IPAddress]
      timespan: 15m
      condition: {gte: 5, field: UserPrincipalName}

This module executes them, so the correlation rules Jackal exports are *tested* rules: the Test
Fire and the test suite run each one next to the hand-written evaluator on the same events and
require identical hits.

Semantics (what "fires" means here; the hit set is every event that takes part):

* ``event_count`` / ``value_count``: per group, a window of ``timespan`` starting at each event;
  when the window's count (of events, or of distinct ``field`` values) meets the condition, all
  its events fire.
* ``temporal``: per group, every rule has an event inside one window; all of those events fire.
* ``temporal_ordered``: per group, events of the rules occur in the listed order within
  ``timespan`` of the chain's first event; every event on such a chain fires.

``aliases`` map one group-by name onto a different field per rule (a reset names the user in
``TargetResources.userPrincipalName``, the registration in ``InitiatedBy.user.userPrincipalName``).
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from app.modules.bianca import identity
from app.modules.bianca.catalog import SigmaRuleSpec
from app.modules.bianca.identity import LogRecord

TYPES = ("event_count", "value_count", "temporal", "temporal_ordered")
_OPS: dict[str, Callable[[float, float], bool]] = {
    "gt": lambda a, b: a > b,
    "gte": lambda a, b: a >= b,
    "lt": lambda a, b: a < b,
    "lte": lambda a, b: a <= b,
    "eq": lambda a, b: a == b,
    "neq": lambda a, b: a != b,
}
_SPAN = re.compile(r"^(\d+)([smhd])$")
_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400}


class CorrelationError(ValueError):
    pass


@dataclass(frozen=True)
class BaseRule:
    name: str
    spec: SigmaRuleSpec


@dataclass(frozen=True)
class Correlation:
    title: str
    type: str
    rules: tuple[str, ...]
    group_by: tuple[str, ...]
    timespan_s: int
    condition: dict[str, Any]
    aliases: dict[str, dict[str, str]]


def timespan_seconds(value: str) -> int:
    m = _SPAN.match(str(value).strip())
    if not m:
        raise CorrelationError(f"timespan {value!r} must look like 15m, 1h, 30s or 1d")
    return int(m.group(1)) * _UNIT[m.group(2)]


def parse(raw: dict[str, Any]) -> tuple[list[BaseRule], Correlation]:
    """``{"rules": [base rule docs with a name], "correlation": correlation doc}``."""
    bases = []
    for doc in raw.get("rules") or []:
        name = doc.get("name")
        if not name:
            raise CorrelationError("every base rule needs a `name`")
        body = {k: v for k, v in doc.items() if k != "name"}
        bases.append(BaseRule(name=name, spec=SigmaRuleSpec(**body)))
    doc = raw.get("correlation") or {}
    c = doc.get("correlation") or {}
    ctype = c.get("type")
    if ctype not in TYPES:
        raise CorrelationError(f"correlation type must be one of {', '.join(TYPES)}")
    rules = tuple(c.get("rules") or ())
    names = {b.name for b in bases}
    if not rules or set(rules) - names:
        raise CorrelationError(f"correlation rules {rules} must name the base rules {names}")
    condition = dict(c.get("condition") or {})
    if ctype in ("event_count", "value_count"):
        ops = [k for k in condition if k in _OPS]
        if len(ops) != 1:
            raise CorrelationError("a count correlation needs exactly one of gt/gte/lt/lte/eq/neq")
        if ctype == "value_count" and not condition.get("field"):
            raise CorrelationError("value_count needs condition.field")
    if ctype.startswith("temporal") and len(rules) < 2:
        raise CorrelationError("a temporal correlation needs at least two rules")
    return bases, Correlation(
        title=str(doc.get("title") or ""),
        type=ctype,
        rules=rules,
        group_by=tuple(c.get("group-by") or ()),
        timespan_s=timespan_seconds(c.get("timespan", "")),
        condition=condition,
        aliases={k: dict(v) for k, v in (c.get("aliases") or {}).items()},
    )


def _values(body: Any, dotted: str) -> list[Any]:
    """Values at a dotted path, fanning out over lists (TargetResources is a list)."""
    cur: list[Any] = [body]
    for part in dotted.split("."):
        nxt: list[Any] = []
        for v in cur:
            for item in v if isinstance(v, list) else [v]:
                if isinstance(item, dict) and part in item:
                    nxt.append(item[part])
        cur = nxt
    out: list[Any] = []
    for v in cur:
        out.extend(v if isinstance(v, list) else [v])
    return [v for v in out if v not in (None, "")]


def _group_keys(c: Correlation, rule: str, r: LogRecord) -> list[tuple[Any, ...]]:
    keys: list[tuple[Any, ...]] = [()]
    for g in c.group_by:
        field = c.aliases.get(g, {}).get(rule, g)
        vals = _values(r.body, field)
        if not vals:
            return []  # an event without the group-by field belongs to no group
        keys = [k + (v,) for k in keys for v in vals]
    return keys


def _meets(c: Correlation, value: float) -> bool:
    return all(op(value, c.condition[k]) for k, op in _OPS.items() if k in c.condition)


def run(bases: list[BaseRule], c: Correlation, records: list[LogRecord]) -> set[str]:
    by_name = {b.name: b for b in bases}
    # (group key) -> [(rule name, record)]
    groups: dict[tuple[Any, ...], list[tuple[str, LogRecord]]] = defaultdict(list)
    for rule in c.rules:
        spec = by_name[rule].spec
        for r in records:
            if identity.sigma_matches(spec, r):
                for key in _group_keys(c, rule, r):
                    groups[key].append((rule, r))

    fired: set[str] = set()
    for members in groups.values():
        rows = [r for _, r in members]
        rule_of = {r.key: rule for rule, r in members}
        if c.type == "event_count":
            fired |= identity.windows_meeting(
                rows, c.timespan_s, lambda _k, n: _meets(c, n), key=lambda r: r.key
            )
        elif c.type == "value_count":
            field = str(c.condition["field"])
            fired |= identity.windows_meeting(
                rows,
                c.timespan_s,
                lambda vals, _n: _meets(c, len(vals)),
                key=lambda r: tuple(_values(r.body, field)),
            )
        elif c.type == "temporal":
            fired |= identity.windows_meeting(
                rows,
                c.timespan_s,
                lambda names, _n: len(names) == len(c.rules),
                key=lambda r: rule_of[r.key],
            )
        else:
            fired |= _ordered(c, members)
    return fired


def _ordered(c: Correlation, members: list[tuple[str, LogRecord]]) -> set[str]:
    """Events on any chain rules[0] -> rules[1] -> ... within timespan of the chain's start."""
    times = {r.key: identity._secs(r) for _, r in members}
    by_rule: dict[str, list[LogRecord]] = defaultdict(list)
    for rule, r in members:
        by_rule[rule].append(r)
    fired: set[str] = set()

    def extend(i: int, chain: list[LogRecord]) -> bool:
        if i == len(c.rules):
            fired.update(r.key for r in chain)
            return True
        start, last = times[chain[0].key], times[chain[-1].key]
        found = False
        for r in by_rule[c.rules[i]]:
            t = times[r.key]
            if last <= t <= start + c.timespan_s and extend(i + 1, [*chain, r]):
                found = True
        return found

    for first in by_rule[c.rules[0]]:
        extend(1, [first])
    return fired


def to_documents(raw: dict[str, Any]) -> list[dict[str, Any]]:
    """The base rules and the correlation as Sigma documents (for a multi-document YAML)."""
    return [*list(raw.get("rules") or []), raw["correlation"]]
