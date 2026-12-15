"""The Fix: the ClickFix awareness simulation shows the lure and never is one."""

from __future__ import annotations

import pytest
import yaml
from fastapi.testclient import TestClient

from app.modules.bianca.catalog import load_catalog
from app.modules.norman import training
from tests.conftest import Users, World
from tests.norman_helpers import assemble, launch_ok

CLICKFIX_PRETEXT = "Shared document — verification required to view"


def _clickfix_campaign(client: TestClient, users: Users, world: World) -> int:
    cid = assemble(client, users, world, title=CLICKFIX_PRETEXT)
    launch_ok(client, users, world, cid)
    return cid


def _landing(client: TestClient, users: Users, cid: int) -> str:
    token = client.get(f"/norman/campaigns/{cid}", headers=users.headers("lead")).json()[
        "landing_token"
    ]
    r = client.get(f"/norman/training/{token}")
    assert r.status_code == 200
    return r.text


def test_clickfix_campaign_maps_to_malicious_copy_and_paste(
    client: TestClient, users: Users, world: World
) -> None:
    cid = _clickfix_campaign(client, users, world)
    c = client.get(f"/norman/campaigns/{cid}", headers=users.headers("lead")).json()
    assert "T1204.004" in c["mitre_techniques"]


def test_clickfix_landing_shows_the_lure_but_is_inert(
    client: TestClient, users: Users, world: World
) -> None:
    html = _landing(client, users, _clickfix_campaign(client, users, world))
    low = html.lower()
    assert "fake" in low and "not a robot" in low and "simulated" in low
    for step in training.CLICKFIX_STEPS:
        assert f"<s>{step}</s>" in html, "the lure's steps are shown struck through"
    for banned in ("<script", "clipboard", "execcommand", "javascript:", "<input", "<form"):
        assert banned not in low, banned
    # No command is ever shown for the visitor to copy.
    for command in ("powershell", "mshta", "iex", "curl ", "cmd.exe"):
        assert command not in low, command


def test_ordinary_phishing_landing_is_unchanged(
    client: TestClient, users: Users, world: World
) -> None:
    cid = assemble(client, users, world)
    launch_ok(client, users, world, cid)
    html = _landing(client, users, cid)
    assert "not a robot" not in html.lower()


@pytest.mark.parametrize(
    "bad",
    [
        "<script>alert(1)</script>",
        "<button onclick=\"navigator.clipboard.writeText('x')\">",
        "<button onclick=\"document.execCommand('copy')\">",
        '<a href="javascript:void(0)">',
    ],
)
def test_inert_guard_rejects_script_and_clipboard(bad: str) -> None:
    with pytest.raises(training.CredentialCaptureError):
        training.assert_inert(f"<html><body>{bad}</body></html>")


def test_clickfix_detection_is_valid_sigma(client: TestClient, users: Users, world: World) -> None:
    entry = load_catalog().by_id()["T1204.004"]
    assert entry.tactic == "execution" and entry.sigma_rule is not None

    cid = _clickfix_campaign(client, users, world)
    gen = client.post(f"/bianca/campaigns/{cid}/artifacts", headers=users.headers("operator"))
    arts = {a["mitre_technique"]: a for a in gen.json()["artifacts"]}
    rule = yaml.safe_load(arts["T1204.004"]["sigma_rule"])
    assert rule["logsource"] == {"category": "process_creation", "product": "windows"}
    assert "selection_parent" in rule["detection"]
    assert "attack.t1204.004" in rule["tags"]
    assert any("RunMRU" in t for t in arts["T1204.004"]["expected_telemetry"])
