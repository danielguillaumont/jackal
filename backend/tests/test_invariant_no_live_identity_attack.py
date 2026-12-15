"""M8 invariant: no live token theft, no real tenant interaction (M8_MODERN_KILL_CHAIN.md).

Asserts that:
  * no M8 module imports a network, HTTP, identity-provider or process-spawning library, and none
    contains an endpoint URL or identity-provider host;
  * running every chain — and evaluating every detection — with all outbound networking blocked
    succeeds and attempts no connection;
  * an emulated run changes nothing but the run record, the local synthetic log store and the
    audit log (no simulation events, no persona/account/campaign changes);
  * nothing in the M8 data model or API can hold a token, cookie, code or secret, or accept a
    URL to proxy / redirect / call back to.
"""

from __future__ import annotations

import ast
import http.client
import re
import socket
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func
from sqlmodel import Session, SQLModel, select

from app.core.clock import utcnow
from app.middleware.gate import authorize
from app.models.killchain import ChainRun, Drill, SyntheticLogEvent
from app.models.user import User
from app.modules.killchain import service
from app.modules.killchain.chains import load_chains
from tests.conftest import Users, World

APP = Path(__file__).resolve().parents[1] / "app"
M8_FILES = sorted(
    [
        *(APP / "modules" / "killchain").glob("*.py"),
        APP / "modules" / "bianca" / "identity.py",
        APP / "modules" / "bianca" / "attack_reference.py",
        APP / "api" / "killchain.py",
        APP / "models" / "killchain.py",
    ]
)

FORBIDDEN_IMPORTS = {
    "socket",
    "ssl",
    "http",
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "websockets",
    "msal",
    "azure",
    "msgraph",
    "kiota_abstractions",
    "oauthlib",
    "requests_oauthlib",
    "authlib",
    "subprocess",
    "smtplib",
    "ftplib",
    "mitmproxy",
    "evilginx",
    "selenium",
    "playwright",
}
IDP_PATTERN = re.compile(
    r"://|login\.microsoftonline|graph\.microsoft\.com|login\.live\.com|sts\.windows\.net|"
    r"/oauth2/|/devicecode\b|/common/|/organizations/",
    re.IGNORECASE,
)


def _imports(tree: ast.AST) -> set[str]:
    mods: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            mods.add(node.module.split(".")[0])
    return mods


def test_m8_files_exist() -> None:
    assert len(M8_FILES) >= 7 and all(p.exists() for p in M8_FILES)


@pytest.mark.parametrize("path", M8_FILES, ids=lambda p: p.name)
def test_no_network_or_identity_provider_code(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    bad = _imports(tree) & FORBIDDEN_IMPORTS
    assert not bad, f"{path.name} imports {bad}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            assert not IDP_PATTERN.search(node.value), f"{path.name}: {node.value[:80]!r}"


class OutboundAttempt(AssertionError):
    pass


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    attempts: list[str] = []

    def block(name: str) -> Any:
        def _raise(*args: Any, **kwargs: Any) -> Any:
            attempts.append(name)
            raise OutboundAttempt(f"outbound network call attempted via {name}")

        return _raise

    monkeypatch.setattr(socket.socket, "connect", block("socket.connect"))
    monkeypatch.setattr(socket.socket, "connect_ex", block("socket.connect_ex"))
    monkeypatch.setattr(socket, "create_connection", block("socket.create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", block("socket.getaddrinfo"))
    monkeypatch.setattr(urllib.request, "urlopen", block("urllib.urlopen"))
    monkeypatch.setattr(http.client.HTTPConnection, "connect", block("http.client"))
    return attempts


def _row_counts(session: Session) -> dict[str, int]:
    return {
        name: session.exec(select(func.count()).select_from(table)).one()
        for name, table in SQLModel.metadata.tables.items()
    }


def test_emulated_runs_make_no_outbound_calls_and_no_real_side_effects(
    client: TestClient, users: Users, world: World, session: Session, no_network: list[str]
) -> None:
    # Called at the service layer (not through the TestClient) so the network block is total.
    operator = session.get(User, users.operator.id)
    assert operator is not None
    before = _row_counts(session)
    runs = 0
    for chain in load_chains().chains:
        gate = authorize(
            session,
            target_id=world.in_scope_id,
            channel=service.CHAIN_CHANNEL,
            actor=operator,
            module=service.MODULE,
            action="chain.run",
            now=utcnow(),
        )
        result = service.run_chain(session, gate, chain.id)
        runs += 1
        for stage in result.stages:
            st = next(s for s in chain.stages if s.order == stage.order)
            assert stage.executed == st.emulated
    panel = service.identity_panel(session, world.engagement_id)
    assert any(d.fired_event_ids for d in panel.detections)
    assert no_network == []

    after = _row_counts(session)
    changed = {t for t in after if after[t] != before[t]}
    assert changed <= {"chainrun", "syntheticlogevent", "auditevent"}, changed
    assert after["chainrun"] - before["chainrun"] == runs
    assert after["auditevent"] - before["auditevent"] == runs  # one audit event per run

    # Every appended event is a verbatim copy of a fixture event — nothing was fetched or forged.
    from app.modules.killchain import logstore

    fixture_bodies = [e.body for e in logstore.load_events()]
    for row in session.exec(select(SyntheticLogEvent)).all():
        assert row.event_json in fixture_bodies


def test_m8_models_cannot_hold_secrets() -> None:
    secretish = re.compile(r"token|cookie|secret|password|credential|code|refresh|bearer", re.I)
    for model in (ChainRun, SyntheticLogEvent, Drill):
        for column in model.__table__.columns:  # type: ignore[attr-defined]
            assert not secretish.search(column.name), f"{model.__name__}.{column.name}"


def test_m8_api_accepts_no_urls_or_secrets(client: TestClient) -> None:
    spec = client.get("/openapi.json").json()
    schemas = spec["components"]["schemas"]
    for path, ops in spec["paths"].items():
        if not path.startswith("/killchain"):
            continue
        for op in ops.values():
            body = op.get("requestBody", {}).get("content", {}).get("application/json")
            if not body:
                continue
            ref = body["schema"]["$ref"].rsplit("/", 1)[-1]
            fields = set(schemas[ref]["properties"])
            assert fields == {"target_id"}, f"{path} accepts {fields}"
