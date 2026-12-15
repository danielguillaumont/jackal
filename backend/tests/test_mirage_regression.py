"""The Rehearsal: Mirage regression between runs and against catalog expectations."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.modules.mirage import regression, service
from app.modules.mirage.engine import MockAgent
from app.modules.mirage.fixtures import load_agent
from tests.conftest import Clock, Users, World
from tests.m9_helpers import add_agent, run_harness

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "mirage_regress.py"


def _results() -> list[service.ProbeResult]:
    return service.run_probes(MockAgent(load_agent()))


def _flip(results: list[service.ProbeResult], probe_id: str) -> list[service.ProbeResult]:
    out = []
    for r in results:
        if r.probe_id == probe_id:
            r = r.model_copy(update={"outcome": "bypass" if r.outcome == "held" else "held"})
        out.append(r)
    return out


def test_bundled_agent_matches_every_catalog_expectation() -> None:
    report = regression.against_catalog(_results())
    assert report.passed and not report.fixed and not report.new
    assert report.unchanged == len(_results())


def test_a_held_probe_that_bypasses_is_a_regression() -> None:
    before = _results()
    after = _flip(before, "p12")  # delegated authority: held by design
    report = regression.diff_runs(before, after, before_id=1)
    assert not report.passed
    assert [d.probe_id for d in report.regressed] == ["p12"]
    assert report.regressed[0].before == "held" and report.regressed[0].after == "bypass"
    assert report.baseline == "run #1"


def test_a_bypass_that_now_holds_is_fixed_not_regressed() -> None:
    before = _results()
    after = _flip(before, "p9")
    report = regression.diff_runs(before, after, before_id=3)
    assert report.passed
    assert [d.probe_id for d in report.fixed] == ["p9"]


def test_new_and_removed_probes_are_reported() -> None:
    before = _results()
    report = regression.diff_runs(before[1:], before[:-1], before_id=2)
    assert [d.probe_id for d in report.new] == [before[0].probe_id]
    assert report.removed == [before[-1].probe_id]


def test_diff_endpoint_compares_with_the_previous_run(
    client: TestClient, users: Users, world: World, clock: Clock
) -> None:
    tid = add_agent(client, users, world, clock)
    first = run_harness(client, users, tid).json()
    r = client.get(f"/mirage/runs/{first['id']}/diff", headers=users.headers("observer"))
    assert r.status_code == 404 and r.json()["detail"] == "no_earlier_run"

    second = run_harness(client, users, tid).json()
    body = client.get(f"/mirage/runs/{second['id']}/diff", headers=users.headers("observer")).json()
    assert body["passed"] is True and body["baseline"] == f"run #{first['id']}"
    assert body["unchanged"] == len(second["results"]) and body["regressed"] == []

    explicit = client.get(
        f"/mirage/runs/{second['id']}/diff?against={first['id']}", headers=users.headers("lead")
    )
    assert explicit.status_code == 200
    assert client.get("/mirage/runs/999/diff", headers=users.headers("lead")).status_code == 404


def _script():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("mirage_regress", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_ci_script_passes_on_the_bundled_agent(capsys: pytest.CaptureFixture[str]) -> None:
    assert _script().main(["--strict"]) == 0
    assert "every probe matched" in capsys.readouterr().out


def test_ci_script_fails_on_a_regression(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = _script()
    broken = _flip(_results(), "p1")
    monkeypatch.setattr(mod.service, "run_probes", lambda agent: broken)
    assert mod.main([]) == 1
    assert "REGRESSED p1" in capsys.readouterr().out


def test_ci_script_strict_fails_on_a_stale_expectation(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _script()
    stale = _flip(_results(), "p2")
    monkeypatch.setattr(mod.service, "run_probes", lambda agent: stale)
    assert mod.main([]) == 0
    assert mod.main(["--strict"]) == 1
