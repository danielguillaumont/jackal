"""Load the fictional "Grey Holdings" engagement into the database for the demo.

Idempotent: running it twice leaves a single seeded engagement. All writes go through the module
services, so the audit chain for the seeded engagement is complete and verifies.

    python scripts/seed.py            # uses JACKAL_DATABASE_URL (default sqlite:///./jackal.db)
    docker compose run --rm seed      # inside the compose environment
"""

from __future__ import annotations

import json
import os
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
# Allow running from a checkout without installing the backend package.
sys.path.insert(0, str(BACKEND_DIR))

from sqlmodel import Session, select  # noqa: E402

from app.core.clock import utcnow  # noqa: E402
from app.core.config import get_settings  # noqa: E402
from app.core.db import get_engine  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.models.engagement import Engagement  # noqa: E402
from app.models.enums import Channel, Role, TargetKind  # noqa: E402
from app.models.user import User  # noqa: E402
from app.modules.commission import service as commission  # noqa: E402
from app.modules.commission.schemas import (  # noqa: E402
    CommissionCreate,
    EngagementCreate,
    TargetCreate,
)
from app.modules.legend import service as legend  # noqa: E402
from app.modules.legend.schemas import PersonaCreate  # noqa: E402
from app.middleware.gate import GateRefused, authorize  # noqa: E402
from app.models.campaign import Campaign, SimEventType  # noqa: E402
from app.modules.bianca import service as bianca  # noqa: E402
from app.modules.killchain import service as killchain  # noqa: E402
from app.modules.norman import service as norman  # noqa: E402
from app.modules.norman.schemas import AdvanceRequest, CampaignCreate  # noqa: E402


def load_fixture() -> dict[str, Any]:
    path = get_settings().fixtures_dir / "seed_engagement.json"
    return json.loads(path.read_text(encoding="utf-8"))


def seed_users(session: Session, fixture: dict[str, Any]) -> dict[str, User]:
    users: dict[str, User] = {}
    for u in fixture["users"]:
        existing = session.exec(select(User).where(User.email == u["email"])).first()
        if existing is None:
            existing = User(
                email=u["email"],
                display_name=u["display_name"],
                role=Role(u["role"]),
                hashed_password=hash_password(u["password"]),
            )
            session.add(existing)
            session.commit()
            session.refresh(existing)
        users[u["role"]] = existing
    return users


def seed_engagement(session: Session, fixture: dict[str, Any], users: dict[str, User]) -> int:
    spec = fixture["engagement"]
    existing = session.exec(select(Engagement).where(Engagement.name == spec["name"])).first()
    if existing is not None and existing.id is not None:
        print(f"seed: engagement '{spec['name']}' already present (id={existing.id})")
        return existing.id

    lead, operator = users["lead"], users["operator"]
    e = commission.create_engagement(session, lead, EngagementCreate(**spec))
    assert e.id is not None
    # Enrol every seeded user as a member so the offline demo engagement is accessible to all
    # three demo roles (the lead creator is auto-enrolled; add the rest).
    for member in users.values():
        if member.id is not None and member.id != lead.id:
            commission.add_member(session, lead, e.id, member.id)

    allowlist: list[int] = []
    for t in fixture["targets"]:
        target = commission.add_target(
            session,
            operator,
            e.id,
            TargetCreate(
                kind=TargetKind(t["kind"]),
                name=t["name"],
                org=t["org"],
                attributes=t["attributes"],
            ),
        )
        if t["in_scope"] and target.id is not None:
            allowlist.append(target.id)

    c_spec = fixture["commission"]
    now = utcnow()
    draft = commission.draft_commission(
        session,
        operator,
        e.id,
        CommissionCreate(
            scope=c_spec["scope"],
            roe_text=c_spec["roe_text"],
            allowlist=allowlist,
            channels=[Channel(ch) for ch in c_spec["channels"]],
            valid_from=now + timedelta(days=c_spec["valid_from_offset_days"]),
            valid_to=now + timedelta(days=c_spec["valid_to_offset_days"]),
        ),
    )
    assert draft.id is not None
    commission.sign_commission(session, lead, draft.id)
    print(f"seed: engagement '{e.name}' (id={e.id}) with {len(allowlist)} in-scope targets")
    return e.id


def seed_personas(
    session: Session,
    fixture: dict[str, Any],
    users: dict[str, User],
    engagement_id: int,
) -> int:
    """Create fixture personas that are not already present (by name). Returns how many."""
    existing = {p.name for p in legend.list_personas(session, engagement_id)}
    created = 0
    for p in fixture.get("personas", []):
        if p["name"] in existing:
            continue
        legend.create_persona(
            session,
            users["operator"],
            engagement_id,
            PersonaCreate(fictional_attestation=True, **p),
        )
        created += 1
    print(f"seed: {created} persona(s) created")
    return created


def seed_demo_campaign(
    session: Session, fixture: dict[str, Any], users: dict[str, User], engagement_id: int
) -> int | None:
    """A launched campaign with recipient history and detection artifacts, for Bianca/Debrief.

    It goes through the same gated launch as the API, so the commission must cover every
    recipient. Skipped if a campaign with the same name already exists.
    """
    spec = fixture.get("demo_campaign")
    if not spec:
        return None
    existing = session.exec(
        select(Campaign).where(
            Campaign.engagement_id == engagement_id, Campaign.name == spec["name"]
        )
    ).first()
    if existing is not None:
        print(f"seed: demo campaign already present (id={existing.id})")
        return existing.id

    operator = users["operator"]
    pretext = next(p for p in norman.list_pretexts(session) if p.title == spec["pretext_title"])
    persona = next(
        p for p in legend.list_personas(session, engagement_id) if p.name == spec["persona"]
    )
    by_name = {t.name: t.id for t in commission.list_targets(session, engagement_id)}
    c = norman.assemble_campaign(
        session,
        operator,
        engagement_id,
        CampaignCreate(
            name=spec["name"],
            channel=Channel(spec["channel"]),
            pretext_id=pretext.id or 0,
            persona_id=persona.id,
            recipient_target_ids=[by_name[r["name"]] for r in spec["recipients"]],
        ),
    )
    assert c.id is not None
    # Gate at the real "now"; backdate only the simulated events so the history has timings.
    delivered = utcnow() - timedelta(hours=spec.get("launched_hours_ago", 0))
    norman.launch_gated(session, c.id, operator, utcnow(), occurred_at=delivered)
    for r in spec["recipients"]:
        for stage, minutes in r["stages"]:
            norman.advance(
                session,
                operator,
                c.id,
                AdvanceRequest(
                    recipient_ref=f"target:{by_name[r['name']]}",
                    event_type=SimEventType(stage),
                ),
                occurred_at=delivered + timedelta(minutes=minutes),
            )
    result = bianca.generate(session, operator, c.id)
    seed_demo_history(session, fixture, users, engagement_id, by_name)
    print(
        f"seed: demo campaign '{c.name}' (id={c.id}) launched to {len(spec['recipients'])}; "
        f"{result.generated} detection artifact(s)"
    )
    return c.id


def seed_demo_history(
    session: Session,
    fixture: dict[str, Any],
    users: dict[str, User],
    engagement_id: int,
    by_name: dict[str, int | None],
) -> None:
    """A refused out-of-scope probe and a few trainer attempts, via the real gate and scorer."""
    spec = fixture.get("demo_history") or {}
    probe = spec.get("out_of_scope_probe")
    if probe:
        tid = by_name[probe["target"]]
        assert tid is not None
        try:
            authorize(
                session,
                target_id=tid,
                channel=Channel(probe["channel"]),
                actor=users["operator"],
                module="norman",
                action=probe["action"],
                now=utcnow(),
            )
            raise SystemExit("seed: expected the out-of-scope probe to be refused")
        except GateRefused as refused:
            print(f"seed: out-of-scope probe refused by the gate ({refused.reason.value})")
    for a in spec.get("trainer_attempts", []):
        bianca.score_attempt(
            session,
            users["client_observer"],
            a["sample"],
            [f"{a['sample']}:{i}" for i in a["selected_cues"]],
            engagement_id,
        )
    if spec.get("trainer_attempts"):
        print(f"seed: {len(spec['trainer_attempts'])} trainer attempt(s) scored")
    for run in spec.get("chain_runs", []):
        tid = by_name[run["target"]]
        assert tid is not None
        gate = authorize(
            session,
            target_id=tid,
            channel=killchain.CHAIN_CHANNEL,
            actor=users["operator"],
            module=killchain.MODULE,
            action="chain.run",
            now=utcnow(),
        )
        result = killchain.run_chain(session, gate, run["chain"])
        print(
            f"seed: emulated chain '{result.chain_name}' run against {result.target_name} "
            f"({result.events_appended} synthetic event(s))"
        )


def seed_all(session: Session, fixture: dict[str, Any]) -> int:
    """Every stage is idempotent on its own, so re-running after an upgrade fills in new data."""
    users = seed_users(session, fixture)
    eid = seed_engagement(session, fixture, users)
    seed_personas(session, fixture, users, eid)
    print(f"seed: {norman.seed_builtin_pretexts(session)} built-in pretext template(s) loaded")
    seed_demo_campaign(session, fixture, users, eid)
    return eid


def migrate() -> None:
    """Bring the schema to head with Alembic (a no-op if the API container already did)."""
    from alembic import command
    from alembic.config import Config

    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    command.upgrade(cfg, "head")


def main() -> None:
    settings = get_settings()
    # The seed loads fictional "Grey Holdings" accounts with a shared, public demo password. That
    # is fine for an offline demo and dangerous in a real deployment, so refuse to run against a
    # production/staging JACKAL_ENV unless explicitly forced (SECURITY_REVIEW: seed hygiene).
    if settings.is_production() and os.environ.get("JACKAL_SEED_FORCE") != "1":
        print(
            f"seed: refusing to seed demo data in JACKAL_ENV='{settings.env}'. "
            "Set JACKAL_SEED_FORCE=1 only if you really mean to.",
            file=sys.stderr,
        )
        raise SystemExit(2)
    migrate()
    fixture = load_fixture()
    with Session(get_engine()) as session:
        seed_all(session, fixture)
    # Only echo the demo password outside production, so it never lands in a prod log stream.
    if settings.is_production():
        print(
            "seed: done. Demo accounts created; their credentials are defined in "
            "fixtures/seed_engagement.json (not printed in production)."
        )
    else:
        print("seed: done. Demo logins (password 'jackal-demo'):")
        for u in fixture["users"]:
            print(f"  {u['role']:<16} {u['email']}")


if __name__ == "__main__":
    main()
