"""Optional real adapters — interface stubs only.

They exist so the integration points are explicit and reviewable. They are never selected by
default, the demo never needs them, and each raises until someone deliberately implements it
for an authorized engagement. Any implementation still runs only behind the authorization gate.
"""

from __future__ import annotations

from app.connectors.base import OsintFinding, TargetRef, WebFinding


class ConnectorNotConfiguredError(RuntimeError):
    pass


class _StubOsint:
    name = "stub"
    tool = "external tool"

    def __init__(self, endpoint: str | None = None) -> None:
        self.endpoint = endpoint

    def collect(self, target: TargetRef) -> list[OsintFinding]:
        raise ConnectorNotConfiguredError(
            f"{self.tool} adapter is a stub. Implement it and select it via env config; "
            "the default 'mock' connector runs fully offline."
        )


class SpiderFootConnector(_StubOsint):
    name = "spiderfoot"
    tool = "SpiderFoot"


class BbotConnector(_StubOsint):
    name = "bbot"
    tool = "BBOT"


class TheHarvesterConnector(_StubOsint):
    name = "theharvester"
    tool = "theHarvester"


class NmapConnector(_StubOsint):
    """Would run an authorized Nmap scan of the client's in-scope perimeter. Stub, never default."""

    name = "nmap"
    tool = "Nmap"


class BurpRestConnector:
    """Would import issues from the Burp Suite REST API for an in-scope web property."""

    name = "burp"

    def __init__(self, endpoint: str | None = None, api_key: str | None = None) -> None:
        self.endpoint = endpoint
        self.api_key = api_key

    def findings(self, base_url: str) -> list[WebFinding]:
        raise ConnectorNotConfiguredError("Burp Suite REST adapter is a stub.")
