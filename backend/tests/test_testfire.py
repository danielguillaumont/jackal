"""The Test Fire: Jackal's identity detections on real exported log formats."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.models.audit import AuditEvent
from app.models.testfire import TestFireRun
from app.modules.bianca import testfire
from tests.conftest import Users, World

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures"
SAMPLES = FIXTURES / "testfire"
NATIVE = (FIXTURES / "synthetic_signin_events.json").read_bytes()


def _fired(report: testfire.TestFireReport) -> dict[str, int]:
    return {d.id: d.fired_rows for d in report.detections}


def _graph_bundle() -> bytes:
    names = ("graph_signins.json", "graph_directory_audits.json", "graph_risk_detections.json")
    return json.dumps({"exports": [json.loads((SAMPLES / n).read_text()) for n in names]}).encode()


@pytest.fixture(scope="module")
def native() -> testfire.TestFireReport:
    return testfire.run(NATIVE)


def test_every_log_detection_fires_on_the_native_fixture(native: testfire.TestFireReport) -> None:
    assert native.formats == ["sentinel"]
    assert native.skipped_rows == 0
    assert set(_fired(native)) == set(testfire.REQUIREMENTS)  # only detections with evaluators
    assert all(n > 0 for n in _fired(native).values())


def test_graph_exports_reproduce_the_native_results(native: testfire.TestFireReport) -> None:
    report = testfire.run(_graph_bundle())
    assert report.formats == ["graph:directoryAudits", "graph:riskDetections", "graph:signIns"]
    assert _fired(report) == _fired(native)
    # Non-interactive Graph sign-ins land in the non-interactive table.
    rows = {t.table: t.rows for t in report.tables}
    assert rows["AADNonInteractiveUserSignInLogs"] == 4
    assert rows["SigninLogs"] == 25


@pytest.mark.parametrize("name", ["loganalytics_signinlogs.csv", "entra_portal_signins.csv"])
def test_signin_only_csv_exports_match_and_report_blind_spots(
    name: str, native: testfire.TestFireReport
) -> None:
    report = testfire.run((SAMPLES / name).read_bytes())
    by_id = {d.id: d for d in report.detections}
    blind = {d.id for d in report.detections if d.readiness == "blind"}
    # Only sign-ins were exported: everything that needs audit, risk or non-interactive logs is
    # blind, and says which table is missing.
    assert blind == {
        "det-token-replay",
        "det-hosting-asn",
        "det-missing-deviceid",
        "det-anomalous-token",
        "det-consent",
        "det-mfa-reset-register",
        "det-signin-after-reset",
        "det-sim-swap",
    }
    assert "AuditLogs (table not in the export)" in by_id["det-consent"].missing
    # Every detection that can see the data finds exactly what it finds on the native fixture.
    for d in report.detections:
        if d.readiness != "blind":
            assert d.fired_rows == _fired(native)[d.id], d.id
    assert report.summary["blind"] == 8


def test_missing_field_degrades_a_detection() -> None:
    src = json.loads(NATIVE)
    for row in src["SigninLogs"]:
        row.pop("AuthenticationProtocol", None)
    report = testfire.run(json.dumps(src).encode())
    d = next(x for x in report.detections if x.id == "det-devicecode")
    assert d.readiness == "degraded"
    assert d.missing == ["SigninLogs.AuthenticationProtocol (in no row)"]
    assert d.fired_rows == 0


def test_hosting_asn_needs_a_watchlist() -> None:
    unset = testfire.run(NATIVE)
    d = next(x for x in unset.detections if x.id == "det-hosting-asn")
    assert d.readiness == "degraded"
    tuned = testfire.run(NATIVE, tuning=testfire.Tuning(hosting_asns=[65001]))
    d = next(x for x in tuned.detections if x.id == "det-hosting-asn")
    assert d.readiness == "ready" and d.fired_rows == 2


def test_tuning_thresholds_change_what_fires() -> None:
    strict = testfire.run(NATIVE, tuning=testfire.Tuning(spray_users=50, fatigue_prompts=50))
    fired = _fired(strict)
    assert fired["det-password-spray"] == 0
    assert fired["det-mfa-fatigue"] == 0
    assert strict.tuning.spray_users == 50


def test_trusted_networks_suppress_findings(native: testfire.TestFireReport) -> None:
    spray = next(d for d in native.detections if d.id == "det-password-spray")
    assert spray.ips
    report = testfire.run(NATIVE, tuning=testfire.Tuning(trusted_networks=[f"{spray.ips[0]}/32"]))
    after = next(d for d in report.detections if d.id == "det-password-spray")
    assert after.fired_rows == 0
    assert after.suppressed_rows == spray.fired_rows


def test_baseline_reports_false_positives_per_day() -> None:
    report = testfire.run(NATIVE, baseline=True)
    assert report.baseline is True
    assert report.span_days and report.span_days > 0
    spray = next(d for d in report.detections if d.id == "det-password-spray")
    assert spray.false_positives_per_day == round(spray.fired_rows / report.span_days, 2)
    assert next(d for d in testfire.run(NATIVE).detections).false_positives_per_day is None


def test_ndjson_and_table_hint() -> None:
    src = json.loads(NATIVE)
    lines = "\n".join(json.dumps(r) for r in src["SigninLogs"])
    report = testfire.run(lines.encode(), table_hint="SigninLogs")
    assert "ndjson" in report.formats
    assert {t.table: t.rows for t in report.tables}["SigninLogs"] == 25


@pytest.mark.parametrize(
    ("data", "hint", "message"),
    [
        (b"", None, "empty"),
        (b"just some words", None, "CSV with a header"),
        (b'{"nothing": "here"}', None, "no sign-in"),
        (b"{not json\n{also not}", None, "NDJSON"),
        (b"[]", "NotATable", "table must be"),
    ],
)
def test_unreadable_input_is_refused(data: bytes, hint: str | None, message: str) -> None:
    with pytest.raises(testfire.TestFireError, match=message):
        testfire.run(data, table_hint=hint)


def test_bad_trusted_network_is_refused() -> None:
    with pytest.raises(testfire.TestFireError, match="not an IP or CIDR"):
        testfire.run(NATIVE, tuning=testfire.Tuning(trusted_networks=["nope"]))


# --- API -----------------------------------------------------------------------------


def _post(client: TestClient, users: Users, eid: int, data: bytes, who: str = "operator", **q):  # type: ignore[no-untyped-def]
    return client.post(
        f"/bianca/engagements/{eid}/test-fire",
        content=data,
        params=q,
        headers={**users.headers(who), "Content-Type": "application/octet-stream"},
    )


def test_api_runs_audits_and_keeps_only_a_summary(
    client: TestClient, users: Users, world: World, session: Session
) -> None:
    eid = world.engagement_id
    r = _post(client, users, eid, _graph_bundle(), label="Nov window", hosting_asns="65001")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["report"]["summary"] == {"ready": 13, "degraded": 0, "blind": 0, "firing": 13}
    assert body["report"]["detections"][0]["evidence"]  # the caller gets the evidence rows
    run = body["run"]
    assert run["label"] == "Nov window" and run["events"] == 36

    # Data minimisation: the kept row has hashes and counts, never a user name or an IP.
    row = session.exec(select(TestFireRun)).one()
    kept = json.dumps(row.model_dump(mode="json"))
    assert "@greyholdings.example" not in kept
    assert "203.0.113." not in kept and "198.51.100." not in kept
    assert row.input_sha256 == body["report"]["input_sha256"]

    ev = session.exec(select(AuditEvent).where(AuditEvent.action == "testfire.run")).one()
    assert ev.engagement_id == eid and ev.module == "bianca"

    listed = client.get(f"/bianca/engagements/{eid}/test-fire", headers=users.headers("observer"))
    assert listed.status_code == 200 and [x["id"] for x in listed.json()] == [run["id"]]


def test_api_refuses_bad_input_and_observers(
    client: TestClient, users: Users, world: World
) -> None:
    eid = world.engagement_id
    assert _post(client, users, eid, b"").status_code == 422
    assert _post(client, users, eid, NATIVE, hosting_asns="x").status_code == 422
    assert _post(client, users, eid, NATIVE, who="observer").status_code == 403


def test_api_refuses_non_members(client: TestClient, users: Users, world: World) -> None:
    lead = users.headers("lead")
    other = client.post(
        "/engagements", json={"name": "Op Foreign", "client_name": "Other"}, headers=lead
    ).json()
    r = _post(client, users, other["id"], NATIVE)
    assert r.status_code == 403
    assert r.json()["detail"]["reason"] == "not_a_member"


def test_upload_route_takes_more_than_the_default_body_cap(
    client: TestClient, users: Users, world: World
) -> None:
    src = json.loads(NATIVE)
    # Pad past the 1 MiB default with benign, valid sign-ins: allowed on the upload route only.
    base = src["SigninLogs"][1]
    src["SigninLogs"] += [dict(base) for _ in range(9000)]
    data = json.dumps(src).encode()
    assert len(data) > 1024 * 1024
    assert _post(client, users, world.engagement_id, data).status_code == 201
    r = client.post(
        f"/bianca/engagements/{world.engagement_id}/ledger",
        content=data,
        headers={**users.headers("operator"), "Content-Type": "application/json"},
    )
    assert r.status_code == 413


def test_cli_reads_several_exports_and_fails_on_blind(capsys: pytest.CaptureFixture[str]) -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "test_fire_cli", ROOT / "scripts" / "test_fire.py"
    )
    assert spec and spec.loader
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)
    graph = [str(SAMPLES / n) for n in ("graph_signins.json", "graph_directory_audits.json")]
    assert (
        cli.main([*graph, str(SAMPLES / "graph_risk_detections.json"), "--hosting-asns", "65001"])
        == 0
    )
    assert "firing 13" in capsys.readouterr().out
    assert cli.main([str(SAMPLES / "entra_portal_signins.csv"), "--fail-on", "blind"]) == 1
    assert "BLIND" in capsys.readouterr().out
    assert cli.main([str(SAMPLES / "entra_portal_signins.csv"), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["blind"] == 8
    assert cli.main([str(ROOT / "LICENSE")]) == 2


def test_cli_markdown_report_is_safe_to_post(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import importlib.util
    import re

    spec = importlib.util.spec_from_file_location(
        "test_fire_cli_md", ROOT / "scripts" / "test_fire.py"
    )
    assert spec and spec.loader
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)
    out = tmp_path / "summary.md"
    out.write_text("earlier step\n")
    sample = SAMPLES / "graph_signins.json"
    assert cli.main([str(sample), "--markdown", str(out)]) == 0
    capsys.readouterr()
    md = out.read_text()
    assert md.startswith("earlier step\n### Detection readiness")  # appended, not overwritten
    rows = [line for line in md.splitlines() if line.startswith("| `det-")]
    report = testfire.run(sample.read_bytes())
    assert len(rows) == len(report.detections)
    # Nothing that identifies a person in the logs: no user names, no IP addresses.
    raw = sample.read_text()
    for d in report.detections:
        for value in [*d.users, *d.ips]:
            assert value and value in raw and value not in md
    assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", md)
    assert "@" not in md
    assert cli._cell("a|b\nc") == "a\\|b c"


def test_sample_route_runs_the_bundled_exports(
    client: TestClient, users: Users, world: World
) -> None:
    eid = world.engagement_id
    url = f"/bianca/engagements/{eid}/test-fire/sample"
    full = client.post(url, params={"sample": "graph-full"}, headers=users.headers("operator"))
    assert full.status_code == 201, full.text
    assert full.json()["report"]["summary"]["blind"] == 0
    partial = client.post(
        url, params={"sample": "portal-signins-only"}, headers=users.headers("operator")
    )
    assert partial.json()["report"]["summary"]["blind"] == 8
    assert partial.json()["run"]["label"] == "sample: portal-signins-only"
    bad = client.post(url, params={"sample": "nope"}, headers=users.headers("operator"))
    assert bad.status_code == 422


# --- proof of detection: into the Ledger and the Debrief -------------------------------


def _sample(client: TestClient, users: Users, eid: int, name: str) -> dict:  # type: ignore[type-arg]
    r = client.post(
        f"/bianca/engagements/{eid}/test-fire/sample",
        params={"sample": name},
        headers=users.headers("operator"),
    )
    assert r.status_code == 201, r.text
    return r.json()


def test_detections_carry_attack_ids_from_the_chains(native: testfire.TestFireReport) -> None:
    ids = {d.id: d.attack_ids for d in native.detections}
    assert "T1557" in ids["det-token-replay"]
    assert ids["det-password-spray"] == ["T1110.003"]
    assert ids["det-mfa-fatigue"] == ["T1621"]
    assert all(ids.values())


def test_test_fire_evidence_flows_into_the_ledger(
    client: TestClient, users: Users, world: World
) -> None:
    eid = world.engagement_id
    run = _sample(client, users, eid, "portal-signins-only")["run"]
    r = client.post(
        f"/bianca/engagements/{eid}/test-fire/{run['id']}/ledger", headers=users.headers("operator")
    )
    assert r.status_code == 201, r.text
    outcomes = {e["technique"]: e["outcome"] for e in r.json()}
    # Token replay and its hosting-ASN partner are both blind on a sign-in-only export.
    assert outcomes["T1557"] == "missed"
    assert outcomes["T1098.005"] == "missed"
    # Spray and MFA fatigue fired on the interactive sign-ins.
    assert outcomes["T1110.003"] == "logged"
    assert outcomes["T1621"] == "logged"
    assert all(e["source"] == f"test-fire #{run['id']}" for e in r.json())
    card = client.get(f"/bianca/engagements/{eid}/scorecard", headers=users.headers("lead")).json()
    assert "T1557" in card["gaps"]

    baseline = _post(client, users, eid, NATIVE, baseline="true").json()["run"]
    refused = client.post(
        f"/bianca/engagements/{eid}/test-fire/{baseline['id']}/ledger",
        headers=users.headers("operator"),
    )
    assert refused.status_code == 422
    missing = client.post(
        f"/bianca/engagements/{eid}/test-fire/9999/ledger", headers=users.headers("operator")
    )
    assert missing.status_code == 404


def test_debrief_reports_the_telemetry_proof(
    client: TestClient, users: Users, world: World
) -> None:
    eid = world.engagement_id
    lead = users.headers("lead")
    none = client.post(f"/engagements/{eid}/debriefs", headers=lead).json()
    assert none["report"]["telemetry_proof"] is None
    md = client.get(f"/debriefs/{none['id']}/report.md", headers=lead).text
    assert "rests on synthetic events only" in md

    _sample(client, users, eid, "portal-signins-only")
    report = client.post(f"/engagements/{eid}/debriefs", headers=lead).json()
    proof = report["report"]["telemetry_proof"]
    assert proof["blind"] == 8 and proof["events"] == 25
    titles = {f["title"]: f for f in report["report"]["findings"]}
    blind = titles["Identity detections are blind in the client's own logs"]
    assert blind["severity"] == "high"
    assert any(e.startswith("det-consent: AuditLogs") for e in blind["evidence"])
    assert "Identity detections fired on the client's real logs" in titles
    assert any(
        "Forward the missing Entra tables" in x["action"] for x in report["report"]["remediation"]
    )
    assert any("own logs" in p for p in report["report"]["executive_summary"])
    md = client.get(f"/debriefs/{report['id']}/report.md", headers=lead).text
    assert "### Telemetry proof (the Test Fire)" in md
    pdf = client.get(f"/debriefs/{report['id']}/report.pdf", headers=lead)
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")

    # A complete export flips the finding to a positive one.
    _sample(client, users, eid, "graph-full")
    full = client.post(f"/engagements/{eid}/debriefs", headers=lead).json()
    titles = {f["title"] for f in full["report"]["findings"]}
    assert "The client's telemetry supports every identity detection" in titles
    assert "Identity detections are blind in the client's own logs" not in titles


# --- other identity providers: Okta and Google Workspace -------------------------------


@pytest.mark.parametrize(
    ("name", "fmt", "blind", "degraded"),
    [
        ("okta_system_log.json", ["okta:systemlog"], {"det-anomalous-token"}, set()),
        (
            "google_workspace_reports.json",
            ["google:admin", "google:login", "google:token", "google:user_accounts"],
            {"det-token-replay", "det-hosting-asn", "det-missing-deviceid", "det-anomalous-token"},
            {"det-devicecode", "det-quishing-mobile"},
        ),
    ],
)
def test_idp_exports_run_the_same_detections(
    name: str,
    fmt: list[str],
    blind: set[str],
    degraded: set[str],
    native: testfire.TestFireReport,
) -> None:
    report = testfire.run(
        (SAMPLES / name).read_bytes(), tuning=testfire.Tuning(hosting_asns=[65001])
    )
    assert report.formats == fmt
    assert {d.id for d in report.detections if d.readiness == "blind"} == blind
    assert {d.id for d in report.detections if d.readiness == "degraded"} == degraded
    # Whatever the provider's logs can see, the detections find exactly what they find on Entra.
    for d in report.detections:
        if d.readiness == "ready":
            assert d.fired_rows == _fired(native)[d.id], d.id
        else:
            assert d.fired_rows == 0, d.id


def test_okta_mapping_details() -> None:
    def ev(event_type: str, **extra: object) -> dict:  # type: ignore[type-arg]
        base = {
            "published": "2026-12-01T10:00:00.000Z",
            "eventType": event_type,
            "outcome": {"result": "SUCCESS"},
            "actor": {"alternateId": "admin@corp.example"},
            "client": {"ipAddress": "192.0.2.9"},
        }
        return {**base, **extra}

    rows = [
        ev("user.mfa.factor.reset_all", target=[{"type": "User", "alternateId": "v@corp.example"}]),
        ev("user.session.start", outcome={"result": "FAILURE", "reason": "INVALID_CREDENTIALS"}),
        ev("system.push.send_factor_verify_push"),
        ev("user.lifecycle.create"),  # recognised, but no detection uses it
    ]
    parsed = testfire.parse_logs(json.dumps(rows).encode())
    assert parsed.ignored == 1
    audit = [r for r in parsed.records if r.table == "AuditLogs"][0]
    assert audit.body["OperationName"] == "Reset user MFA methods"
    assert audit.body["TargetResources"] == [{"userPrincipalName": "v@corp.example"}]
    codes = sorted(r.body["ResultType"] for r in parsed.records if r.table == "SigninLogs")
    assert codes == [50126, 500121]


def test_missing_field_suppresses_artefact_hits() -> None:
    """Okta SSO events without a device object must not all 'lack a device id'."""
    rows = [
        {
            "published": f"2026-12-01T10:0{i}:00Z",
            "eventType": "user.authentication.sso",
            "outcome": {"result": "SUCCESS"},
            "actor": {"alternateId": "u@corp.example"},
            "client": {"ipAddress": "192.0.2.9", "userAgent": {}},
            "authenticationContext": {"externalSessionId": "s1"},
        }
        for i in range(3)
    ]
    report = testfire.run(json.dumps(rows).encode())
    d = next(x for x in report.detections if x.id == "det-missing-deviceid")
    assert d.readiness == "degraded"
    assert d.fired_rows == 0


def test_idp_sample_routes(client: TestClient, users: Users, world: World) -> None:
    for name in ("okta", "google-workspace"):
        body = _sample(client, users, world.engagement_id, name)
        assert body["report"]["summary"]["firing"] >= 7
