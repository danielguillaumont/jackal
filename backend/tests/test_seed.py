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


def test_seeded_engagement_supports_the_m9_beats(session: Session) -> None:
    """The bundled agent is commissioned on ai_agent; a seeded person passes Sniper's checks."""
    from app.core.clock import utcnow
    from app.middleware.gate import authorize
    from app.models.enums import Channel, TargetKind
    from app.models.user import User
    from app.modules.mirage import service as mirage
    from app.modules.sniper import service as sniper

    seed = load_seed()
    eid = seed.seed_all(session, seed.load_fixture())
    targets = {t.name: t for t in session.exec(select(Target).where(Target.engagement_id == eid))}
    agent = targets["Grey Assistant"]
    assert agent.kind == TargetKind.ai_agent and agent.attributes_json["adapter"] == "bundled"
    operator = session.exec(select(User).where(User.email == "operator@jackal.local")).one()
    gate = authorize(
        session,
        target_id=agent.id or 0,
        channel=Channel.ai_agent,
        actor=operator,
        module=mirage.MODULE,
        action=mirage.ACTION,
        now=utcnow(),
    )
    run = mirage.run_harness(session, gate)
    assert (run.held, run.bypassed) == (6, 16)
    points, problem = sniper.fictional_check(session, targets["Marguerite Vasseur"])
    assert problem is None and points == ["m.vasseur@greyholdings.example"]
    assert verify_chain(session, eid).valid


def test_seed_refuses_production_without_force(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """main() must not load demo accounts into a production environment unless forced."""
    import pytest

    seed = load_seed()

    class _ProdSettings:
        env = "production"

        def is_production(self) -> bool:
            return True

    monkeypatch.setattr(seed, "get_settings", lambda: _ProdSettings())
    monkeypatch.delenv("JACKAL_SEED_FORCE", raising=False)
    # migrate()/seed_all() must never be reached; make them explode if they are.
    monkeypatch.setattr(seed, "migrate", lambda: (_ for _ in ()).throw(AssertionError("migrated")))

    with pytest.raises(SystemExit) as exc:
        seed.main()
    assert exc.value.code == 2
