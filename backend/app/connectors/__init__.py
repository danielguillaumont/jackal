"""Connector selection. `mock` (offline, fixtures-backed) is the default."""

from __future__ import annotations

from app.connectors.base import OsintConnector, WebTestConnector
from app.connectors.mock import MockOsintConnector, MockWebTestConnector
from app.connectors.real import (
    BbotConnector,
    BurpRestConnector,
    SpiderFootConnector,
    TheHarvesterConnector,
)
from app.core.config import get_settings

_OSINT = {
    "spiderfoot": SpiderFootConnector,
    "bbot": BbotConnector,
    "theharvester": TheHarvesterConnector,
}


def get_osint_connector() -> OsintConnector:
    """FastAPI dependency; tests may override it."""
    settings = get_settings()
    choice = settings.osint_connector.lower()
    if choice == "mock":
        return MockOsintConnector(settings.fixtures_dir)
    if choice in _OSINT:
        return _OSINT[choice]()
    raise ValueError(f"unknown JACKAL_OSINT_CONNECTOR '{settings.osint_connector}'")


def get_web_connector() -> WebTestConnector:
    settings = get_settings()
    if settings.web_connector.lower() == "burp":
        return BurpRestConnector()
    return MockWebTestConnector(settings.fixtures_dir)
