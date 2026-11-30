"""The demo seed loads a complete, verifiable engagement and is idempotent."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

from sqlmodel import Session, select

from app.core.audit import verify_chain
from app.models.engagement import Commission, Engagement, Target
from app.models.persona import Persona

SEED_PATH = Path(__file__).resolve().parents[2] / "scripts" / "seed.py"


def load_seed() -> ModuleType:
    spec = importlib.util.spec_from_file_location("jackal_seed", SEED_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_seed_is_complete_and_idempotent(session: Session) -> None:
    seed = load_seed()
    fixture = seed.load_fixture()
    eid = seed.seed_all(session, fixture)
    assert seed.seed_all(session, fixture) == eid

    assert len(session.exec(select(Engagement)).all()) == 1
    assert len(session.exec(select(Persona)).all()) == len(fixture["personas"])
    targets = session.exec(select(Target).where(Target.engagement_id == eid)).all()
    commission = session.exec(select(Commission).where(Commission.engagement_id == eid)).one()
    assert commission.status == "active"
    out_of_scope = [t for t in targets if t.id not in commission.allowlist_json]
    assert [t.name for t in out_of_scope] == ["Edmund Pryce"]
    assert verify_chain(session, eid).valid


def test_fixture_is_marked_fictional() -> None:
    fixture = load_seed().load_fixture()
    assert "FICTIONAL" in fixture["_notice"]
    for t in fixture["targets"]:
        email = t["attributes"].get("email")
        if email:
            assert email.endswith(".example"), "seed data must use the reserved .example TLD"
