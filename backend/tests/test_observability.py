"""Operability: request ids, structured logs, Prometheus metrics, and the readiness probe."""

from __future__ import annotations

import io
import json
import logging
import re
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlmodel import Session

from app.api.health import ALEMBIC_DIR, expected_schema_heads
from app.core.observability import (
    METRICS,
    JsonFormatter,
    Metrics,
    _accept_or_new,
    configure_logging,
)
from tests.conftest import Users, World

HEX32 = re.compile(r"^[0-9a-f]{32}$")


@pytest.fixture
def log_lines() -> Iterator[io.StringIO]:
    """Capture the `jackal` loggers as JSON lines, whatever format the app configured."""
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.setFormatter(JsonFormatter())
    logger = logging.getLogger("jackal")
    configure_logging("json", "INFO")  # also re-enables loggers a migration test disabled
    logger.addHandler(handler)
    try:
        yield buf
    finally:
        logger.removeHandler(handler)


def _records(buf: io.StringIO) -> list[dict[str, object]]:
    return [json.loads(line) for line in buf.getvalue().splitlines() if line.strip()]


# --- request ids ------------------------------------------------------------------------------


def test_every_response_carries_a_request_id(client: TestClient) -> None:
    r = client.get("/auth/config")
    assert HEX32.match(r.headers["x-request-id"])
    assert client.get("/auth/config").headers["x-request-id"] != r.headers["x-request-id"]


def test_a_plain_caller_request_id_is_kept_and_an_unsafe_one_replaced(client: TestClient) -> None:
    kept = client.get("/auth/config", headers={"X-Request-ID": "lb-7f3a.42_x"})
    assert kept.headers["x-request-id"] == "lb-7f3a.42_x"
    for hostile in ('a" injected="1', "x" * 65, "line\\nbreak", "spa ce"):
        r = client.get("/auth/config", headers={"X-Request-ID": hostile})
        assert HEX32.match(r.headers["x-request-id"]), hostile
    assert _accept_or_new(None) != _accept_or_new(None)


def test_request_id_is_visible_to_the_browser_through_cors(client: TestClient) -> None:
    r = client.get("/auth/config", headers={"Origin": "http://localhost:5173"})
    assert "x-request-id" in r.headers.get("access-control-expose-headers", "").lower()


# --- structured logs --------------------------------------------------------------------------


def test_access_log_is_one_json_line_per_request_with_the_route_template(
    client: TestClient, users: Users, world: World, log_lines: io.StringIO
) -> None:
    r = client.get(
        f"/engagements/{world.engagement_id}?code=SECRET-AUTH-CODE",
        headers={**users.headers("lead"), "X-Request-ID": "trace-1"},
    )
    assert r.status_code == 200
    access = [rec for rec in _records(log_lines) if rec["logger"] == "jackal.access"]
    assert len(access) == 1
    line = access[0]
    assert line["request_id"] == "trace-1"
    assert line["route"] == "/engagements/{engagement_id}"
    assert line["method"] == "GET" and line["status"] == 200
    assert isinstance(line["duration_ms"], float)
    raw = log_lines.getvalue()
    # Neither the query string, the bearer token nor the raw id-bearing path reaches the log.
    assert "SECRET-AUTH-CODE" not in raw
    assert users.headers("lead")["Authorization"].split()[1] not in raw
    assert f"/engagements/{world.engagement_id}" not in raw


def test_probes_and_scrapes_are_counted_but_not_logged(
    client: TestClient, log_lines: io.StringIO
) -> None:
    client.get("/health")
    client.get("/metrics")
    assert [r for r in _records(log_lines) if r["logger"] == "jackal.access"] == []


def test_refused_sign_in_is_logged_without_the_password(
    client: TestClient, users: Users, log_lines: io.StringIO
) -> None:
    before = METRICS.value("jackal_auth_failures_total", reason="invalid_credentials")
    r = client.post("/auth/login", json={"email": "lead@jackal.test", "password": "hunter2-wrong"})
    assert r.status_code == 401
    assert METRICS.value("jackal_auth_failures_total", reason="invalid_credentials") == before + 1
    refused = [rec for rec in _records(log_lines) if rec["msg"] == "auth refused"]
    assert refused and refused[0]["reason"] == "invalid_credentials"
    assert "hunter2-wrong" not in log_lines.getvalue()


# --- metrics ----------------------------------------------------------------------------------


def test_requests_are_counted_by_route_template_not_raw_path(
    client: TestClient, users: Users, world: World
) -> None:
    labels = {"method": "GET", "route": "/engagements/{engagement_id}", "status": "200"}
    before = METRICS.value("jackal_http_requests_total", **labels)
    client.get(f"/engagements/{world.engagement_id}", headers=users.headers("lead"))
    assert METRICS.value("jackal_http_requests_total", **labels) == before + 1

    unmatched = {"method": "GET", "route": "unmatched", "status": "404"}
    before = METRICS.value("jackal_http_requests_total", **unmatched)
    for i in range(5):
        client.get(f"/probe-{i}/wp-admin")
    assert METRICS.value("jackal_http_requests_total", **unmatched) == before + 5
    body = client.get("/metrics").text
    assert "probe-" not in body and "wp-admin" not in body


def test_gate_refusals_and_audit_writes_are_counted(
    client: TestClient, users: Users, world: World
) -> None:
    refused_before = METRICS.value("jackal_gate_refusals_total", reason="out_of_scope_target")
    audit_before = METRICS.value("jackal_audit_events_total", module="approach")
    r = client.post(f"/targets/{world.out_of_scope_id}/collect", headers=users.headers("operator"))
    assert r.status_code == 403
    assert r.json()["detail"]["reason"] == "out_of_scope_target"
    after = METRICS.value("jackal_gate_refusals_total", reason="out_of_scope_target")
    assert after == refused_before + 1
    # The refusal itself is an audit entry (safety invariant §2.5).
    assert METRICS.value("jackal_audit_events_total", module="approach") == audit_before + 1


def test_metrics_render_in_prometheus_text_format(client: TestClient) -> None:
    client.get("/health")
    r = client.get("/metrics")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain; version=0.0.4")
    body = r.text
    for name in (
        "jackal_http_requests_total",
        "jackal_http_request_duration_seconds",
        "jackal_gate_refusals_total",
        "jackal_audit_events_total",
        "jackal_auth_failures_total",
        "jackal_process_start_time_seconds",
    ):
        assert f"# TYPE {name} " in body
    sample = re.compile(r'^[a-z_]+(\{([a-z_]+="[^"\\]*(\\.[^"\\]*)*",?)*\})? [0-9.e+-]+$')
    for line in body.splitlines():
        assert line.startswith("#") or sample.match(line), line
    assert 'route="/health",status="200"' in body


def test_histogram_buckets_are_cumulative() -> None:
    m = Metrics()
    for seconds in (0.001, 0.02, 0.02, 3.0, 60.0):
        m.observe({"method": "GET", "route": "/x"}, seconds)
    body = m.render()
    assert 'le="0.005"} 1' in body
    assert 'le="0.025"} 3' in body
    assert 'le="5"} 4' in body
    assert 'le="+Inf"} 5' in body
    assert '_count{method="GET",route="/x"} 5' in body


def test_label_values_are_escaped() -> None:
    m = Metrics()
    m.inc("jackal_auth_failures_total", {"reason": 'a"b\\c\nd'})
    assert 'reason="a\\"b\\\\c\\nd"' in m.render()


def test_metrics_token_is_required_when_set(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = "scrape-" + "k3Y9pQ7xV2mR8tL4wN6bZ1cF5hJ0sD"
    monkeypatch.setenv("JACKAL_METRICS_TOKEN", token)
    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics", headers={"Authorization": "Bearer nope"}).status_code == 401
    ok = client.get("/metrics", headers={"Authorization": f"Bearer {token}"})
    assert ok.status_code == 200 and "jackal_http_requests_total" in ok.text


def test_metrics_are_off_in_production_without_a_token(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("JACKAL_ENV", "prod")
    assert client.get("/metrics").status_code == 404


def test_weak_metrics_token_is_a_boot_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.core.boot import check_settings
    from app.core.config import get_settings

    monkeypatch.setenv("JACKAL_METRICS_TOKEN", "short")
    codes = {f.code for f in check_settings(get_settings())}
    assert "metrics_token_weak" in codes


# --- readiness --------------------------------------------------------------------------------


def _stamp(session: Session, revisions: list[str]) -> None:
    conn = session.connection()
    conn.execute(text("CREATE TABLE IF NOT EXISTS alembic_version (version_num VARCHAR(32))"))
    conn.execute(text("DELETE FROM alembic_version"))
    for rev in revisions:
        conn.execute(text("INSERT INTO alembic_version VALUES (:v)"), {"v": rev})
    session.commit()


@pytest.fixture
def unstamp(session: Session) -> Iterator[None]:
    yield
    session.connection().execute(text("DROP TABLE IF EXISTS alembic_version"))
    session.commit()


def test_ready_when_the_database_is_at_this_builds_schema(
    client: TestClient, session: Session, unstamp: None
) -> None:
    _stamp(session, sorted(expected_schema_heads()))
    r = client.get("/health/ready")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "ready"
    assert {c["name"]: c["ok"] for c in body["checks"]} == {"database": True, "schema": True}


def test_not_ready_when_migrations_were_skipped(
    client: TestClient, session: Session, unstamp: None
) -> None:
    _stamp(session, ["0016"])
    r = client.get("/health/ready")
    assert r.status_code == 503
    schema = next(c for c in r.json()["checks"] if c["name"] == "schema")
    assert not schema["ok"] and "expected" in schema["detail"]


def test_not_ready_when_the_schema_was_never_migrated(client: TestClient) -> None:
    r = client.get("/health/ready")
    assert r.status_code == 503
    schema = next(c for c in r.json()["checks"] if c["name"] == "schema")
    assert schema["detail"].startswith("unreadable")


def test_not_ready_when_the_database_is_down(client: TestClient) -> None:
    from sqlalchemy import create_engine

    from app.core.db import get_session

    dead = create_engine("sqlite:////nonexistent-dir/jackal.db")

    def _down() -> Iterator[Session]:
        with Session(dead) as s:
            yield s

    client.app.dependency_overrides[get_session] = _down  # type: ignore[attr-defined]
    r = client.get("/health/ready")
    assert r.status_code == 503
    assert r.json()["checks"] == [
        {
            "name": "database",
            "ok": False,
            "detail": "unreachable: OperationalError",
            "ms": r.json()["checks"][0]["ms"],
        }
    ]
    # Liveness is unaffected: a database outage must not get the process restarted.
    assert client.get("/health").status_code == 200


def test_expected_heads_match_the_migration_scripts() -> None:
    heads = expected_schema_heads()
    assert len(heads) == 1
    newest = sorted(p.name for p in ALEMBIC_DIR.joinpath("versions").glob("0*.py"))[-1]
    assert newest.startswith(next(iter(heads)))
