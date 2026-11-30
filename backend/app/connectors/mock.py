"""Offline connectors that read canned findings from `fixtures/`. The demo default."""

from __future__ import annotations

import json
from pathlib import Path

from app.connectors.base import OsintFinding, TargetRef, WebFinding


class MockOsintConnector:
    """Serves planted OSINT breadcrumbs for the fictional Grey Holdings engagement."""

    name = "mock-osint"

    def __init__(self, fixtures_dir: Path) -> None:
        self._path = fixtures_dir / "osint" / "grey_holdings.json"

    def _load(self) -> dict[str, list[dict[str, object]]]:
        if not self._path.exists():
            return {}
        data = json.loads(self._path.read_text(encoding="utf-8"))
        return data.get("findings", {})

    def collect(self, target: TargetRef) -> list[OsintFinding]:
        rows = self._load().get(target.name, [])
        return [
            OsintFinding(
                source=str(r["source"]),
                data_type=str(r["data_type"]),
                value=str(r["value"]),
                confidence=float(r["confidence"]),  # type: ignore[arg-type]
                citation=str(r["citation"]),
            )
            for r in rows
        ]


class MockWebTestConnector:
    """Serves canned web findings, standing in for an imported Burp Suite issue list."""

    name = "mock-web"

    def __init__(self, fixtures_dir: Path) -> None:
        self._path = fixtures_dir / "web" / "findings.json"

    def findings(self, base_url: str) -> list[WebFinding]:
        if not self._path.exists():
            return []
        rows = json.loads(self._path.read_text(encoding="utf-8")).get(base_url, [])
        return [WebFinding(**r) for r in rows]
