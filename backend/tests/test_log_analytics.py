"""Live Test Fire connector: pulls only what the detections read, only from Azure's own hosts."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

import pytest

from app.connectors import log_analytics as la
from app.modules.bianca import testfire
from app.modules.killchain.logstore import load_events

WS = "0b6f1a2c-3d4e-4f50-8a6b-7c8d9e0f1a2b"


def _la_response(rows: list[dict[str, Any]], columns: tuple[str, ...]) -> bytes:
    return json.dumps(
        {
            "tables": [
                {
                    "name": "PrimaryResult",
                    "columns": [{"name": c, "type": "string"} for c in columns],
                    # Log Analytics serialises dynamic columns as JSON strings.
                    "rows": [
                        [
                            json.dumps(r[c]) if isinstance(r.get(c), dict | list) else r.get(c, "")
                            for c in columns
                        ]
                        for r in rows
                    ],
                }
            ]
        }
    ).encode()


class FakeWorkspace:
    """Answers each table's query from the synthetic events, like the Query API would."""

    def __init__(self, missing: tuple[str, ...] = ()) -> None:
        self.calls: list[tuple[str, dict[str, Any], dict[str, str]]] = []
        self.missing = missing
        self.by_table: dict[str, list[dict[str, Any]]] = {}
        for e in load_events():
            self.by_table.setdefault(e.table, []).append(e.body)

    def __call__(self, url: str, body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
        req = json.loads(body)
        self.calls.append((url, req, headers))
        table = req["query"].split("\n", 1)[0]
        if table in self.missing:
            err = {
                "error": {
                    "code": "BadArgumentError",
                    "innererror": {
                        "code": "SemanticError",
                        "message": f"Failed to resolve table '{table}'",
                    },
                }
            }
            return 400, json.dumps(err).encode()
        return 200, _la_response(self.by_table.get(table, []), la.COLUMNS[table])


def _report(data: bytes) -> dict[str, Any]:
    r = testfire.run(data).model_dump()
    return {
        "detections": [
            {k: d[k] for k in ("id", "readiness", "fired_rows", "missing")} for d in r["detections"]
        ],
        "summary": r["summary"],
    }


def test_pull_queries_every_table_from_the_query_api() -> None:
    ws = FakeWorkspace()
    p = la.pull(WS, "tok", days=7, post=ws)
    assert [c[1]["query"].split("\n", 1)[0] for c in ws.calls] == list(la.COLUMNS)
    for url, req, headers in ws.calls:
        assert urlsplit(url).netloc == "api.loganalytics.io"
        assert url.endswith(f"/v1/workspaces/{WS}/query")
        assert headers["Authorization"] == "Bearer tok" and req["timespan"] == "P7D"
        assert "ago(7d)" in req["query"] and "take 250001" in req["query"]
    assert sum(p.per_table.values()) == len(p.rows) > 0 and not p.missing_tables


def test_projection_loses_nothing_the_test_fire_reads() -> None:
    """Pulling only COLUMNS gives the same verdicts as the full events."""
    events = load_events()
    full = json.dumps([{**e.body, "Type": e.table} for e in events]).encode()
    pulled = la.to_export(la.pull(WS, "tok", post=FakeWorkspace()))
    assert _report(pulled) == _report(full)


def test_a_table_the_workspace_never_received_is_blind_not_an_error() -> None:
    p = la.pull(WS, "tok", post=FakeWorkspace(missing=("AADNonInteractiveUserSignInLogs",)))
    assert p.missing_tables == ["AADNonInteractiveUserSignInLogs"]
    report = testfire.run(la.to_export(p))
    by_id = {d.id: d for d in report.detections}
    assert by_id["det-token-replay"].readiness == "blind"


def test_other_query_errors_fail_loudly_without_the_token() -> None:
    def refuse(url: str, body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
        return 403, json.dumps({"error": {"code": "InsufficientAccessError"}}).encode()

    with pytest.raises(la.LogAnalyticsError) as exc:
        la.pull(WS, "secret-token", post=refuse)
    assert "InsufficientAccessError" in str(exc.value) and "secret-token" not in str(exc.value)


def test_too_many_rows_is_refused() -> None:
    with pytest.raises(la.LogAnalyticsError, match="fewer --days"):
        la.pull(WS, "tok", limit=1, post=FakeWorkspace())


@pytest.mark.parametrize(
    "workspace,days,cloud",
    [("my-workspace", 7, "public"), (WS, 0, "public"), (WS, 31, "public"), (WS, 7, "evil")],
)
def test_inputs_are_validated_before_any_request(workspace: str, days: int, cloud: str) -> None:
    ws = FakeWorkspace()
    with pytest.raises(la.LogAnalyticsError):
        la.pull(workspace, "tok", days=days, cloud=cloud, post=ws)
    assert ws.calls == []


def test_client_credentials_go_only_to_the_clouds_token_endpoint() -> None:
    seen: list[tuple[str, bytes]] = []

    def post(url: str, body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
        seen.append((url, body))
        return 200, b'{"access_token": "abc"}'

    assert la.client_credentials_token("contoso.onmicrosoft.com", "app", "s3cret", "usgov", post)
    url, body = seen[0]
    assert url == "https://login.microsoftonline.us/contoso.onmicrosoft.com/oauth2/v2.0/token"
    assert b"scope=https%3A%2F%2Fapi.loganalytics.us%2F.default" in body
    with pytest.raises(la.LogAnalyticsError):
        la.client_credentials_token("evil.com/../x", "app", "s", "public", post)


def test_refused_token_request_does_not_echo_the_secret() -> None:
    def post(url: str, body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
        return 401, b'{"error": "invalid_client", "error_description": "bad s3cret"}'

    with pytest.raises(la.LogAnalyticsError) as exc:
        la.client_credentials_token("tenant", "app", "s3cret", post=post)
    assert "invalid_client" in str(exc.value) and "s3cret" not in str(exc.value)


def _cli():  # type: ignore[no-untyped-def]
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parents[2] / "scripts" / "test_fire.py"
    spec = importlib.util.spec_from_file_location("test_fire_cli_la", path)
    assert spec and spec.loader
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)
    return cli


def test_cli_pulls_a_workspace(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = FakeWorkspace(missing=("AADUserRiskEvents",))
    monkeypatch.setattr(la, "http_post", ws)
    monkeypatch.setenv("JACKAL_LA_TOKEN", "tok")
    cli = _cli()
    assert cli.main(["--workspace", WS, "--days", "3", "--hosting-asns", "65001"]) == 0
    out, err = capsys.readouterr()
    assert "pulled" in err and "AADUserRiskEvents: not in this workspace" in err
    assert "[BLIND   ] det-anomalous-token" in out
    assert all(req["timespan"] == "P3D" for _, req, _ in ws.calls)
    assert cli.main(["--workspace", WS, "--fail-on", "blind"]) == 1


def test_cli_needs_credentials_and_one_input(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for k in ("JACKAL_LA_TOKEN", "AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET"):
        monkeypatch.delenv(k, raising=False)
    cli = _cli()
    assert cli.main(["--workspace", WS]) == 2
    assert "JACKAL_LA_TOKEN" in capsys.readouterr().err
    assert cli.main([]) == 2
    assert cli.main(["x.json", "--workspace", WS]) == 2


def test_upload_refuses_plain_http_unless_in_cluster_is_declared() -> None:
    cli = _cli()
    with pytest.raises(ValueError, match="allow-http"):
        cli.upload("http://jackal-backend:8000", 1, b"{}", {}, "tok")
