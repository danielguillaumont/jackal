"""Loader for the maintainer-authored detection catalog (`fixtures/detection_catalog.json`).

Jackal does not author detection content in code. This module only validates the fixture's shape
and exposes it by ATT&CK id; the content itself lives in, and is owned through, the fixture.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.core.config import get_settings

CATALOG_SCHEMA = "jackal.detection_catalog.v1"


class SigmaRuleSpec(BaseModel):
    """A structured Sigma rule as provided by the catalog (serialized to YAML on demand)."""

    model_config = ConfigDict(extra="allow")

    title: str
    status: str = "experimental"
    description: str = ""
    logsource: dict[str, Any]
    detection: dict[str, Any]
    level: str = "medium"
    tags: list[str] = []


class CatalogTechnique(BaseModel):
    model_config = ConfigDict(extra="ignore")

    attack_id: str
    name: str
    tactic: str
    jackal_module: str
    detectability: str
    expected_telemetry: list[str]
    sigma_rule: SigmaRuleSpec | None = None
    sigma_note: str | None = None
    awareness_lesson: str


class DetectionCatalog(BaseModel):
    schema_: str
    note: str = ""
    techniques: list[CatalogTechnique]

    def by_id(self) -> dict[str, CatalogTechnique]:
        return {t.attack_id: t for t in self.techniques}


class CatalogError(ValueError):
    pass


def catalog_path() -> Path:
    return get_settings().fixtures_dir / "detection_catalog.json"


@lru_cache(maxsize=4)
def _load(path: str, mtime: float) -> DetectionCatalog:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if raw.get("schema") != CATALOG_SCHEMA:
        raise CatalogError(f"expected schema {CATALOG_SCHEMA!r}, got {raw.get('schema')!r}")
    catalog = DetectionCatalog(
        schema_=raw["schema"], note=raw.get("note", ""), techniques=raw.get("techniques", [])
    )
    ids = [t.attack_id for t in catalog.techniques]
    if len(ids) != len(set(ids)):
        raise CatalogError("duplicate attack_id in detection catalog")
    return catalog


def load_catalog(path: Path | None = None) -> DetectionCatalog:
    p = path or catalog_path()
    if not p.exists():
        raise CatalogError(f"detection catalog not found at {p}")
    return _load(str(p), p.stat().st_mtime)
