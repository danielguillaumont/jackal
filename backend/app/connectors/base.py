"""Connector protocols (CLAUDE.md §8).

Recon and web-testing integrations sit behind these interfaces so Jackal builds and demos with no
external calls: the default implementations read from `fixtures/`. Real adapters are optional and
selected by environment configuration.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable


@dataclass(frozen=True)
class TargetRef:
    """What a connector is told about a target. Connectors never see the database."""

    target_id: int
    name: str
    kind: str
    org: str
    attributes: dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class OsintFinding:
    source: str
    data_type: str
    value: str
    confidence: float
    citation: str


@dataclass(frozen=True)
class WebFinding:
    title: str
    severity: str
    url: str
    detail: str


@runtime_checkable
class OsintConnector(Protocol):
    name: str

    def collect(self, target: TargetRef) -> list[OsintFinding]:
        """Return passive, cited findings about the target."""
        ...


@runtime_checkable
class WebTestConnector(Protocol):
    name: str

    def findings(self, base_url: str) -> list[WebFinding]:
        """Return findings for an in-scope web property (read-only import, no active scanning)."""
        ...
