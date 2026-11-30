"""Connector selection. `mock` (offline, fixtures-backed) is the default."""

from __future__ import annotations

from app.connectors.base import OsintConnector, OsintFinding, TargetRef, WebTestConnector
from app.connectors.mock import MockOsintConnector, MockWebTestConnector
from app.connectors.nmap import MockNmapConnector
from app.connectors.real import (
    BbotConnector,
    BurpRestConnector,
    NmapConnector,
    SpiderFootConnector,
    TheHarvesterConnector,
)
from app.core.config import get_settings

_OSINT = {
    "spiderfoot": SpiderFootConnector,
    "bbot": BbotConnector,
    "theharvester": TheHarvesterConnector,
}


class CompositeOsintConnector:
    """Runs several connectors for one collection and concatenates their findings."""

    def __init__(self, connectors: list[OsintConnector]) -> None:
        self.connectors = connectors
        self.name = "+".join(c.name for c in connectors)

    def collect(self, target: TargetRef) -> list[OsintFinding]:
        return [f for c in self.connectors for f in c.collect(target)]


def _people_connector(choice: str) -> OsintConnector:
    if choice == "mock":
        return MockOsintConnector(get_settings().fixtures_dir)
    if choice in _OSINT:
        return _OSINT[choice]()
    raise ValueError(f"unknown JACKAL_OSINT_CONNECTOR '{choice}'")


def get_nmap_connector() -> OsintConnector | None:
    """Attack-surface enrichment: `mock` (default, synthetic scan), `nmap` (stub) or `off`."""
    settings = get_settings()
    choice = settings.nmap_connector.lower()
    if choice == "mock":
        return MockNmapConnector(settings.fixtures_dir)
    if choice == "nmap":
        return NmapConnector()
    if choice == "off":
        return None
    raise ValueError(f"unknown JACKAL_NMAP_CONNECTOR '{settings.nmap_connector}'")


def get_osint_connector() -> OsintConnector:
    """FastAPI dependency; tests may override it. People OSINT plus attack-surface enrichment."""
    connectors = [_people_connector(get_settings().osint_connector.lower())]
    nmap = get_nmap_connector()
    if nmap is not None:
        connectors.append(nmap)
    return CompositeOsintConnector(connectors)


def get_web_connector() -> WebTestConnector:
    settings = get_settings()
    if settings.web_connector.lower() == "burp":
        return BurpRestConnector()
    return MockWebTestConnector(settings.fixtures_dir)
