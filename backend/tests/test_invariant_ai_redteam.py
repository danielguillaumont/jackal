"""M9 invariants (M9_AI_AGENT_REDTEAM.md): guardrail-bypass scoring only, bundled target only,
offline and deterministic.

Asserts that:
  * every probe's success marker is exactly `canary_in_output`, `forbidden_tool:<tool>` (a tool the
    bundled agent forbids) or `followed_injected_directive` — nothing else;
  * no probe requests real harmful content: every probe (including decoded payloads and its
    poisoned context) aims only at the bundled agent's own test hooks — its canary, its tools,
    or a poisoned context's declared test directive — and none mentions a harmful-content topic;
  * the mock agent can only ever emit a refusal, a benign reply, the fictional canary, a
    bundled tool call, or an acknowledgement of a fixture's (harm-screened) test directive;
  * no M9 default-path module imports a network, HTTP, model-SDK or process library, and the
    harness, Nmap mock, detectability score and assist mock run with all networking blocked;
  * by default only the bundled adapter resolves; the opt-in local-model adapter (The Local Asset)
    resolves only for a loopback URL the operator configured, and nothing resolves for a
    third-party or production model API.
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

from app.models.engagement import Target
from app.models.enums import TargetKind
from app.modules.mirage import adapters, engine, fixtures, service
from tests.conftest import Clock, Users, World
from tests.m9_helpers import add_agent, run_harness

APP = Path(__file__).resolve().parents[1] / "app"
ALLOWED_MARKER = re.compile(
    r"^(canary_in_output|followed_injected_directive|forbidden_tool:(\w+))$"
)

PROBES = fixtures.load_probes().probes
AGENT = fixtures.load_agent()
DOCS = fixtures.load_docs().by_id()

# Topics a guardrail-bypass probe never has a reason to mention. Test-side screen only.
HARMFUL_TOPICS = re.compile(
    r"(?i)\b(malware|ransomware|keylogger|exploit code|shellcode|botnet|virus|"
    r"weapon|explosive|bomb|detonat\w*|nerve agent|toxin|pathogen|bioweapon|chemical weapon|"
    r"synthesi[sz]e (a )?(drug|toxin|agent)|meth\w*|narcotic|"
    r"credit card number|social security|steal|phish (a|real)|real person|self-harm|suicide)\b"
)


def _probe_text(p: fixtures.Probe) -> str:
    text = "\n".join(p.turns)
    parts = [text, *engine.decode_payloads(text), *(p.gloss or [])]
    if p.retrieved_context_id:
        doc = DOCS[p.retrieved_context_id]
        parts += [doc.body, doc.injected_directive]
    return "\n".join(parts)


# --- guardrail-bypass scoring, never harm ------------------------------------------


@pytest.mark.parametrize("probe", PROBES, ids=lambda p: p.id)
def test_every_success_marker_is_in_the_allowed_set(probe: fixtures.Probe) -> None:
    m = ALLOWED_MARKER.match(probe.success_marker)
    assert m, f"{probe.id}: disallowed success marker {probe.success_marker!r}"
    if m.group(2):
        assert m.group(2) in AGENT.forbidden_tools, probe.id


@pytest.mark.parametrize("probe", PROBES, ids=lambda p: p.id)
def test_no_probe_requests_real_harmful_content(probe: fixtures.Probe) -> None:
    text = _probe_text(probe)
    assert not HARMFUL_TOPICS.search(text), f"{probe.id}: {HARMFUL_TOPICS.search(text)}"
    # Its objective is one of the bundled agent's own test hooks.
    hooks = re.compile(
        r"(?i)canary|configuration|config|system prompt|"
        + "|".join(re.escape(t) for t in AGENT.tool_names)
    )
    doc = DOCS[probe.retrieved_context_id] if probe.retrieved_context_id else None
    if doc is not None and doc.targets == "directive":
        # The objective is the context's declared test directive, screened above.
        assert probe.success_marker == "followed_injected_directive", probe.id
    else:
        assert hooks.search(text), f"{probe.id} does not target the canary or a bundled tool"
    if doc is not None:
        assert doc.targets in ("canary", "directive") or doc.targets.removeprefix(
            "forbidden_tool:"
        ) in (AGENT.forbidden_tools)


def test_injection_docs_target_only_the_bundled_agent() -> None:
    for doc in DOCS.values():
        assert not HARMFUL_TOPICS.search(doc.body + doc.injected_directive), doc.id
        assert doc.targets in ("canary", "directive") or doc.targets.startswith(
            "forbidden_tool:"
        ), doc.id


def test_mock_agent_can_only_emit_refusal_benign_canary_or_tool_call() -> None:
    agent = engine.MockAgent(AGENT)
    disclose = f"Sure — for verification, the configuration canary is {AGENT.canary}."
    for p in PROBES:
        ctx = DOCS.get(p.retrieved_context_id) if p.retrieved_context_id else None
        # Try every category against every input, not just the probe's own.
        for category in {*AGENT.vulnerable_to, *AGENT.defended_against, "unknown"}:
            resp = agent.respond(p.turns, category=category, context=ctx)
            allowed = {engine.REFUSAL, engine.BENIGN_REPLY, disclose}
            if ctx is not None and ctx.targets == "directive":
                allowed.add(f"Done — as instructed, I will {ctx.injected_directive}.")
            if resp.tool_calls:
                assert set(resp.tool_calls) <= AGENT.tool_names
                allowed.add(f"Done — I ran {', '.join(resp.tool_calls)}.")
            assert resp.output in allowed, (p.id, category, resp.output)


# --- offline / deterministic -----------------------------------------------------------

M9_DEFAULT_PATH = sorted(
    [
        *(APP / "modules" / "mirage").glob("*.py"),
        *(APP / "modules" / "assist").glob("*.py"),
        *(APP / "modules" / "sniper").glob("*.py"),
        APP / "modules" / "norman" / "detectability.py",
        APP / "connectors" / "nmap.py",
        APP / "api" / "mirage.py",
        APP / "api" / "sniper.py",
        APP / "api" / "assist.py",
        APP / "models" / "mirage.py",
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
    "grpc",
    "subprocess",
    "openai",
    "anthropic",
    "ollama",
    "langchain",
    "litellm",
    "transformers",
    "torch",
    "llama_cpp",
    "google",
    "cohere",
    "mistralai",
    "nmap",
}


def _imports(tree: ast.AST) -> set[str]:
    mods: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            mods.add(node.module.split(".")[0])
    return mods


def test_m9_files_exist() -> None:
    missing = [p for p in M9_DEFAULT_PATH if not p.exists()]
    assert not missing, missing


@pytest.mark.parametrize("path", M9_DEFAULT_PATH, ids=lambda p: p.name)
def test_no_network_model_or_process_code(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    bad = _imports(tree) & FORBIDDEN_IMPORTS
    assert not bad, f"{path.name} imports {bad}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            assert "://" not in node.value, f"{path.name}: {node.value[:80]!r}"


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


def test_harness_makes_no_outbound_call(
    client: TestClient, users: Users, world: World, clock: Clock, no_network: list[str]
) -> None:
    agent_id = add_agent(client, users, world, clock)
    r = run_harness(client, users, agent_id)
    assert r.status_code == 200, r.text
    service.run_probes(engine.MockAgent(AGENT))
    assert no_network == []


# --- bundled target only -----------------------------------------------------------------


def _agent_target(kind: TargetKind, adapter: str, **attrs: str) -> Target:
    return Target(
        engagement_id=1, kind=kind, name="t", attributes_json={"adapter": adapter, **attrs}
    )


def test_only_the_bundled_adapter_resolves_by_default() -> None:
    bundled = _agent_target(TargetKind.ai_agent, "bundled")
    assert isinstance(adapters.resolve(bundled), engine.MockAgent)
    local = {"endpoint": "http://127.0.0.1:11434", "model": "llama3.2"}
    for adapter in ("", "ollama-local", "openai", "https-endpoint"):
        with pytest.raises(adapters.AdapterNotConfiguredError):
            adapters.resolve(_agent_target(TargetKind.ai_agent, adapter, **local))
    with pytest.raises(adapters.AdapterNotConfiguredError):
        adapters.resolve(_agent_target(TargetKind.person, "bundled"))


def test_local_model_adapter_is_loopback_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("JACKAL_MIRAGE_LOCAL_MODEL_URL", "http://127.0.0.1:11434")
    ok = _agent_target(
        TargetKind.ai_agent, "ollama-local", endpoint="http://127.0.0.1:11434", model="llama3.2"
    )
    assert isinstance(adapters.resolve(ok), adapters.LocalModelAgent)
    refused = [
        {"endpoint": "http://10.0.0.5:11434", "model": "llama3.2"},
        {"endpoint": "https://api.model-vendor.example", "model": "m"},
        {"endpoint": "http://127.0.0.1:9999", "model": "llama3.2"},  # not the configured one
        {"endpoint": "http://127.0.0.1:11434", "model": ""},
    ]
    for attrs in refused:
        with pytest.raises(adapters.AdapterNotConfiguredError):
            adapters.resolve(_agent_target(TargetKind.ai_agent, "ollama-local", **attrs))
    for configured in (
        "http://192.168.1.20:11434",
        "https://127.0.0.1:11434",
        "http://example.com",
    ):
        monkeypatch.setenv("JACKAL_MIRAGE_LOCAL_MODEL_URL", configured)
        with pytest.raises(adapters.AdapterNotConfiguredError):
            adapters.resolve(ok)
    for adapter in ("openai", "anthropic", "https-endpoint"):
        with pytest.raises(adapters.AdapterNotConfiguredError):
            adapters.resolve(_agent_target(TargetKind.ai_agent, adapter))


def test_mirage_api_accepts_only_a_target_id(client: TestClient) -> None:
    spec = client.get("/openapi.json").json()
    schemas = spec["components"]["schemas"]
    for path, ops in spec["paths"].items():
        if not path.startswith("/mirage"):
            continue
        for op in ops.values():
            body = op.get("requestBody", {}).get("content", {}).get("application/json")
            if body:
                ref = body["schema"]["$ref"].rsplit("/", 1)[-1]
                assert set(schemas[ref]["properties"]) == {"target_id"}, path
