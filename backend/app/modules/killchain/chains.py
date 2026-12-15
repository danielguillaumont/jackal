"""Loader for the maintainer-authored attack chains (`fixtures/attack_chains.json`).

A chain is an ordered list of ATT&CK-mapped stages. Jackal only ever runs chains in EMULATED
mode (M8 safety invariants): a stage marked `emulated: true` performs no attack and touches no
real identity provider — it only appends synthetic events to the local log store. Stages marked
`emulated: false` are the benign steps Jackal already performs elsewhere (gated recon, the
training-page simulation); the chain engine references them but does not execute them.

The loader refuses any chain in which a token-theft / identity-abuse technique is not emulated,
so a fixture can never turn a stage into a live one.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from app.core.config import get_settings

CHAINS_SCHEMA = "jackal.attack_chains.v1"

# Techniques that would involve real token / session / account abuse if performed for real.
# Every stage using one of these MUST be emulated.
MUST_BE_EMULATED = frozenset(
    {
        "T1557",
        "T1550.004",
        "T1539",
        "T1528",
        "T1078.004",
        "T1114.002",
        "T1098.005",
        "T1110.003",
        "T1621",
    }
)


class ChainStage(BaseModel):
    model_config = ConfigDict(extra="ignore")

    order: int
    name: str
    attack_id: str
    module: str
    emulated: bool
    action: str
    detection_ids: list[str] = []


class AttackChain(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    description: str
    stages: list[ChainStage]


class ChainSet(BaseModel):
    schema_: str
    note: str = ""
    chains: list[AttackChain]

    def by_id(self) -> dict[str, AttackChain]:
        return {c.id: c for c in self.chains}


class ChainError(ValueError):
    pass


def validate(chains: list[AttackChain]) -> None:
    ids = [c.id for c in chains]
    if len(ids) != len(set(ids)):
        raise ChainError("duplicate chain id")
    for c in chains:
        orders = [s.order for s in c.stages]
        if orders != sorted(orders) or len(orders) != len(set(orders)):
            raise ChainError(f"{c.id}: stage order must be strictly increasing")
        for s in c.stages:
            if s.attack_id in MUST_BE_EMULATED and not s.emulated:
                raise ChainError(
                    f"{c.id} stage {s.order} ({s.attack_id}) must be emulated: Jackal never "
                    "performs live token theft or identity abuse"
                )


def parse(raw: dict) -> ChainSet:  # type: ignore[type-arg]
    if raw.get("schema") != CHAINS_SCHEMA:
        raise ChainError(f"expected schema {CHAINS_SCHEMA!r}, got {raw.get('schema')!r}")
    cs = ChainSet(schema_=raw["schema"], note=raw.get("note", ""), chains=raw.get("chains", []))
    validate(cs.chains)
    return cs


def chains_path() -> Path:
    return get_settings().fixtures_dir / "attack_chains.json"


@lru_cache(maxsize=4)
def _load(path: str, mtime: float) -> ChainSet:
    return parse(json.loads(Path(path).read_text(encoding="utf-8")))


def load_chains(path: Path | None = None) -> ChainSet:
    p = path or chains_path()
    if not p.exists():
        raise ChainError(f"attack chains not found at {p}")
    return _load(str(p), p.stat().st_mtime)
