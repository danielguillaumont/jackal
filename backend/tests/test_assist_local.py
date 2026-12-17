"""Operator assist on a local model: loopback only, opt-in, and held to grounding checks.

No model runs here: the transport is replaced by scripted replies, so each test pins what Jackal
does with a given model output.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest
from fastapi.testclient import TestClient

from app.connectors import ollama_local
from app.modules.assist import backends
from app.modules.assist.backends import AssistOutputRefused, AssistRequest, Fact
from app.modules.assist.local_model import TRAINING_MARKER, OllamaAssist, check_grounded
from tests.conftest import Users, World

LOOPBACK = "http://127.0.0.1:11434"
FACTS = [
    Fact("email_pattern", "first.last@greyholdings.example", 0.9, "mock:company-site"),
    Fact("role", "Head of Finance", 0.8, "mock:press-release"),
]


def _req(task: str = "osint_summary", **over: object) -> AssistRequest:
    base: dict[str, object] = dict(task=task, subject="Avery Stone", org="Grey Holdings")
    base["facts"] = FACTS
    base.update(over)
    return AssistRequest(**base)  # type: ignore[arg-type]


def _pretext_req() -> AssistRequest:
    return _req(
        "pretext_draft",
        channel="email",
        template_title="Updated expense policy",
        template_body=f"Hi {{first_name}}, please review the policy here: {TRAINING_MARKER}",
        values={"first_name": "Avery"},
    )


# --- grounding checks --------------------------------------------------------------------------


def test_grounded_summary_passes() -> None:
    text = "- Role: Head of Finance (mock:press-release)\n- Email: first.last@greyholdings.example"
    assert check_grounded(f"  {text}  ", _req()) == text


@pytest.mark.parametrize(
    ("reply", "what"),
    [
        ("Contact avery.stone@realbank.example for details.", "email address"),
        ("Call the desk on +1 (555) 010-2345 today.", "phone number"),
        ("Read more at https://grey-holdings-login.example/reset", "link"),
        ("See www.greyholdings-portal.example for the policy.", "link"),
    ],
)
def test_invented_contact_details_and_links_are_refused(reply: str, what: str) -> None:
    with pytest.raises(AssistOutputRefused, match=what):
        check_grounded(reply, _req())


def test_a_link_that_is_in_the_inputs_is_allowed() -> None:
    cited = [*FACTS, Fact("site", "https://greyholdings.example/about", 0.7, "mock:site")]
    req = _req(facts=cited)
    assert check_grounded("Source: https://greyholdings.example/about.", req)


def test_pretext_must_keep_the_training_link_marker() -> None:
    with pytest.raises(AssistOutputRefused, match="training-page"):
        check_grounded(
            "Subject: Updated expense policy\n\nHi Avery, please review.", _pretext_req()
        )
    ok = f"Subject: Updated expense policy\n\nHi Avery, the new policy: {TRAINING_MARKER}"
    assert check_grounded(ok, _pretext_req()) == ok


@pytest.mark.parametrize("reply", ["", "   ", "x" * 4001])
def test_empty_or_oversized_replies_are_refused(reply: str) -> None:
    with pytest.raises(AssistOutputRefused):
        check_grounded(reply, _req())


def test_prompt_carries_the_rules_and_only_the_given_inputs() -> None:
    seen: list[list[dict[str, str]]] = []

    def transport(url: str, model: str, messages: list[dict[str, str]]) -> str:
        seen.append(messages)
        assert url == LOOPBACK and model == "test-model"
        return f"Subject: Updated expense policy\n\nHi Avery: {TRAINING_MARKER}"

    OllamaAssist(LOOPBACK, "test-model", transport).draft(_pretext_req())
    system, user = seen[0]
    assert system["role"] == "system" and "Never ask the reader" in system["content"]
    assert "Avery Stone" in user["content"] and "Head of Finance" in user["content"]
    assert TRAINING_MARKER in user["content"]


@pytest.mark.parametrize("url", ["http://10.0.0.5:11434", "https://127.0.0.1:11434"])
def test_only_loopback_models(url: str) -> None:
    with pytest.raises(ValueError):
        OllamaAssist(url, "m")


# --- through the API: gated, audited, refusals audited -----------------------------------------


@pytest.fixture
def local_model(monkeypatch: pytest.MonkeyPatch) -> Callable[[Callable[..., str]], None]:
    monkeypatch.setenv("JACKAL_ASSIST_BACKEND", "ollama")
    monkeypatch.setenv("JACKAL_ASSIST_LOCAL_MODEL_URL", LOOPBACK)
    monkeypatch.setenv("JACKAL_ASSIST_LOCAL_MODEL", "test-model")

    def use(reply: Callable[..., str]) -> None:
        monkeypatch.setattr(ollama_local, "chat", reply)

    return use


def _draft(client: TestClient, users: Users, world: World) -> object:
    client.post(f"/targets/{world.in_scope_id}/collect", headers=users.headers("operator"))
    return client.post(
        f"/assist/targets/{world.in_scope_id}/draft",
        json={"task": "osint_summary"},
        headers=users.headers("operator"),
    )


def _audit(client: TestClient, users: Users, world: World) -> list[dict]:  # type: ignore[type-arg]
    return client.get(  # type: ignore[no-any-return]
        f"/engagements/{world.engagement_id}/audit", headers=users.headers("lead")
    ).json()


def test_local_model_draft_is_gated_and_audited_with_the_model_name(
    client: TestClient, users: Users, world: World, local_model
) -> None:  # type: ignore[no-untyped-def]
    local_model(lambda url, model, messages, timeout=0: "- A finding, from the dossier.")
    info = client.get("/assist/backend", headers=users.headers("observer")).json()
    assert info["name"] == "ollama" and info["model_called"] is True
    assert "test-model" in info["note"]
    r = _draft(client, users, world)
    assert r.status_code == 200, r.text  # type: ignore[attr-defined]
    body = r.json()  # type: ignore[attr-defined]
    assert body["backend"] == "ollama" and body["model_called"] is True
    ev = max(_audit(client, users, world), key=lambda e: e["id"])
    assert ev["action"] == "assist.draft"
    assert ev["payload"]["model"] == "test-model"


def test_a_secret_request_from_the_model_is_refused_and_audited(
    client: TestClient, users: Users, world: World, local_model
) -> None:  # type: ignore[no-untyped-def]
    local_model(lambda *a, **k: "Please reply with your password to confirm.")
    r = _draft(client, users, world)
    assert r.status_code == 422  # type: ignore[attr-defined]
    ev = max(_audit(client, users, world), key=lambda e: e["id"])
    assert ev["action"] == "assist.refused"
    assert "password" in ev["payload"]["reason"]
    assert "Please reply" not in str(ev["payload"])  # the reason, never the draft


def test_an_invented_link_from_the_model_is_refused_and_audited(
    client: TestClient, users: Users, world: World, local_model
) -> None:  # type: ignore[no-untyped-def]
    local_model(lambda *a, **k: "Summary. More at https://totally-real-portal.example/x")
    r = _draft(client, users, world)
    assert r.status_code == 422  # type: ignore[attr-defined]
    assert max(_audit(client, users, world), key=lambda e: e["id"])["action"] == "assist.refused"


def test_unreachable_local_model_is_a_502(
    client: TestClient, users: Users, world: World, local_model
) -> None:  # type: ignore[no-untyped-def]
    def down(*a: object, **k: object) -> str:
        raise ollama_local.LocalModelError("local model is unreachable")

    local_model(down)
    assert _draft(client, users, world).status_code == 502  # type: ignore[attr-defined]


def test_a_non_loopback_model_address_is_refused_before_any_call(
    client: TestClient, users: Users, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("JACKAL_ASSIST_BACKEND", "ollama")
    monkeypatch.setenv("JACKAL_ASSIST_LOCAL_MODEL_URL", "http://203.0.113.9:11434")

    def never(*a: object, **k: object) -> str:
        raise AssertionError("no connection may be attempted")

    monkeypatch.setattr(ollama_local, "chat", never)
    assert backends.get_assist_backend().model_called is False
    r = _draft(client, users, world)
    assert r.status_code == 503 and "loopback" in r.json()["detail"]  # type: ignore[attr-defined]


def test_out_of_scope_target_never_reaches_the_model(
    client: TestClient, users: Users, world: World, local_model
) -> None:  # type: ignore[no-untyped-def]
    def never(*a: object, **k: object) -> str:
        raise AssertionError("the gate must refuse before the model is called")

    local_model(never)
    r = client.post(
        f"/assist/targets/{world.out_of_scope_id}/draft",
        json={"task": "osint_summary"},
        headers=users.headers("operator"),
    )
    assert r.status_code == 403
