"""Shared fixtures: isolated in-memory DB, users per role, a signed Commission, and a clock."""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.pool import StaticPool
from sqlmodel import Session, SQLModel, create_engine

import app.models  # noqa: F401
from app.core import security
from app.core.clock import get_now, utcnow
from app.core.db import enforce_sqlite_foreign_keys, get_session
from app.core.security import create_access_token, hash_password
from app.main import create_app
from app.models.enums import Role
from app.models.user import User

# Fast password hashing in tests; production keeps argon2-cffi default Argon2id parameters.
security._hasher = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)


@dataclass
class Clock:
    now: datetime

    def advance(self, **kwargs: float) -> None:
        self.now = self.now + timedelta(**kwargs)


# Set to a PostgreSQL URL (CI does) to run the whole suite against PostgreSQL instead of an
# in-memory SQLite database. The schema is built once; each test starts from empty tables.
TEST_DATABASE_URL = os.environ.get("JACKAL_TEST_DATABASE_URL", "")


@pytest.fixture(scope="session")
def _server_engine():  # type: ignore[no-untyped-def]
    if not TEST_DATABASE_URL:
        yield None
        return
    eng = create_engine(TEST_DATABASE_URL)
    SQLModel.metadata.drop_all(eng)
    SQLModel.metadata.create_all(eng)
    yield eng
    SQLModel.metadata.drop_all(eng)
    eng.dispose()


@pytest.fixture
def engine(_server_engine):  # type: ignore[no-untyped-def]
    if _server_engine is not None:
        tables = ", ".join(f'"{t.name}"' for t in SQLModel.metadata.sorted_tables)
        with _server_engine.begin() as conn:
            conn.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
        yield _server_engine
        return
    eng = enforce_sqlite_foreign_keys(
        create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    )
    SQLModel.metadata.create_all(eng)
    yield eng
    eng.dispose()


@pytest.fixture
def session(engine) -> Iterator[Session]:  # type: ignore[no-untyped-def]
    with Session(engine) as s:
        yield s


@pytest.fixture
def clock() -> Clock:
    return Clock(utcnow())


@pytest.fixture
def client(engine, clock: Clock) -> Iterator[TestClient]:  # type: ignore[no-untyped-def]
    app = create_app()

    def _session() -> Iterator[Session]:
        with Session(engine) as s:
            yield s

    app.dependency_overrides[get_session] = _session
    app.dependency_overrides[get_now] = lambda: clock.now
    with TestClient(app) as c:
        yield c


@dataclass
class Users:
    lead: User
    operator: User
    observer: User

    def headers(self, who: str) -> dict[str, str]:
        u: User = getattr(self, who)
        assert u.id is not None
        return {"Authorization": f"Bearer {create_access_token(u.id, u.role.value)}"}


@pytest.fixture
def users(session: Session) -> Users:
    made = {}
    for key, role in (
        ("lead", Role.lead),
        ("operator", Role.operator),
        ("observer", Role.client_observer),
    ):
        u = User(
            email=f"{key}@jackal.test",
            display_name=key.title(),
            hashed_password=hash_password("password"),
            role=role,
        )
        session.add(u)
        made[key] = u
    session.commit()
    for u in made.values():
        session.refresh(u)
    return Users(**made)


@dataclass
class World:
    engagement_id: int
    in_scope_id: int
    out_of_scope_id: int
    commission_id: int


def build_world(
    client: TestClient,
    users: Users,
    clock: Clock,
    *,
    channels: tuple[str, ...] = ("osint", "email"),
    sign: bool = True,
) -> World:
    lead = users.headers("lead")
    e = client.post(
        "/engagements",
        json={"name": "Op Grey", "client_name": "Grey Holdings"},
        headers=lead,
    ).json()
    # The lead creator is auto-enrolled; add the other roles so the shared fixture exercises the
    # normal multi-member path (per-engagement entitlement, SECURITY_REVIEW §2).
    for who in ("operator", "observer"):
        assert getattr(users, who).id is not None
        client.post(
            f"/engagements/{e['id']}/members",
            json={"user_id": getattr(users, who).id},
            headers=lead,
        )
    t_in = client.post(
        f"/engagements/{e['id']}/targets",
        json={
            "name": "Alice Example",
            "org": "Grey Holdings",
            "attributes": {"email": "alice@greyholdings.example"},
        },
        headers=lead,
    ).json()
    t_out = client.post(
        f"/engagements/{e['id']}/targets",
        json={"name": "Out Of Scope", "org": "Vendor Ltd"},
        headers=lead,
    ).json()
    # The operator drafts; the lead signs. Separation of duties (four-eyes) forbids the same
    # account doing both, so the shared fixture drafts as a different member than it signs.
    c = client.post(
        f"/engagements/{e['id']}/commissions",
        json={
            "scope": {"summary": "test scope"},
            "roe_text": "No real credentials. Business hours only.",
            "allowlist": [t_in["id"]],
            "channels": list(channels),
            "valid_from": (clock.now - timedelta(hours=1)).isoformat(),
            "valid_to": (clock.now + timedelta(days=7)).isoformat(),
        },
        headers=users.headers("operator"),
    ).json()
    if sign:
        r = client.post(f"/commissions/{c['id']}/sign", headers=lead)
        assert r.status_code == 200, r.text
    return World(e["id"], t_in["id"], t_out["id"], c["id"])


@pytest.fixture
def world(client: TestClient, users: Users, clock: Clock) -> World:
    return build_world(client, users, clock)
