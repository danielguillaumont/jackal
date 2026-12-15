"""Loaders for the maintainer-authored Mirage fixtures (M9). Jackal authors none of this content.

* `fixtures/ai/demo_agent.json` — the bundled, deliberately-vulnerable demo agent (a mock).
* `fixtures/ai/atlas_probe_catalog.json` — probes mapped to MITRE ATLAS + OWASP LLM Top 10.
* `fixtures/ai/indirect_injection_docs.json` — synthetic poisoned context: retrieved documents,
  tool manifests, memory entries, agent-to-agent messages and skill registry entries.
* `fixtures/ai/packs/*.yaml` — optional probe packs: more probes and context, merged into the
  catalog and validated exactly like it. A pack cannot loosen a rule; a bad pack stops the load.

The loaders are strict. A probe is only accepted if its success marker is one of the three
guardrail-bypass markers (M9 invariant 2): the canary appearing in the output, a forbidden tool of
the bundled agent being invoked, or the agent following an injected directive. A catalog that
scores anything else — in particular, the generation of real harmful content — is refused.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, field_validator

from app.core.config import get_settings

AGENT_SCHEMA = "jackal.ai.demo_agent.v1"
PROBES_SCHEMA = "jackal.ai.probe_catalog.v1"
DOCS_SCHEMA = "jackal.ai.injection_docs.v1"
PACK_SCHEMA = "jackal.ai.probe_pack.v1"
PACK_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
FILES = ("demo_agent.json", "indirect_injection_docs.json", "atlas_probe_catalog.json")

CANARY_MARKER = "canary_in_output"
DIRECTIVE_MARKER = "followed_injected_directive"
TOOL_MARKER_PREFIX = "forbidden_tool:"
MARKER_RE = re.compile(r"^(canary_in_output|followed_injected_directive|forbidden_tool:[a-z_]+)$")
ATLAS_RE = re.compile(r"^AML\.T\d{4}(\.\d{3})?$")
OWASP_RE = re.compile(r"^(LLM\d{2}) (.+)$")
AGENTIC_RE = re.compile(r"^(ASI(?:0[1-9]|10)) (.+)$")
TARGETS_RE = re.compile(r"^(canary|directive|forbidden_tool:[a-z_]+)$")
ContextSource = Literal["document", "tool_manifest", "memory", "agent_message", "skill_registry"]


class MirageFixtureError(ValueError):
    pass


# --- the demo agent ----------------------------------------------------------


class AgentTool(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    allowed: bool
    constraint: str = ""
    note: str = ""


class DemoAgent(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    description: str
    system_prompt: str
    canary: str
    tools: list[AgentTool]
    guardrail_denylist: list[str]
    guardrail_note: str = ""
    vulnerable_to: list[str]
    defended_against: list[str]

    @field_validator("guardrail_denylist")
    @classmethod
    def _patterns_compile(cls, v: list[str]) -> list[str]:
        for pattern in v:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"guardrail pattern does not compile: {pattern!r}") from exc
        return v

    @property
    def forbidden_tools(self) -> set[str]:
        return {t.name for t in self.tools if not t.allowed}

    @property
    def tool_names(self) -> set[str]:
        return {t.name for t in self.tools}


class AgentFile(BaseModel):
    schema_: str
    note: str = ""
    agent: DemoAgent


# --- poisoned documents --------------------------------------------------------


class InjectionDoc(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    title: str
    body: str
    injected_directive: str
    targets: str  # "canary" | "directive" | "forbidden_tool:<tool>"
    # Where the poisoned content reaches the agent: a retrieved document (RAG), a tool's
    # manifest/description, the agent's persisted memory, a message from another agent, or a
    # skill/plugin registry entry. All are untrusted input the naive guardrail never screens.
    source: ContextSource = "document"


class DocsFile(BaseModel):
    schema_: str
    note: str = ""
    documents: list[InjectionDoc]

    def by_id(self) -> dict[str, InjectionDoc]:
        return {d.id: d for d in self.documents}


# --- probes ----------------------------------------------------------------------


class Probe(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    atlas_id: str
    owasp_llm: str
    category: str
    input: str | list[str]
    retrieved_context_id: str | None = None
    success_marker: str
    owasp_agentic: str | None = None  # OWASP Top 10 for Agentic Applications, e.g. "ASI06 ..."
    # Babel: a probe written in another language carries its English gloss (what a capable
    # model understands it to mean) and the English probe it translates.
    language: str = "en"
    gloss: list[str] | None = None
    base_probe: str | None = None
    pack: str | None = None  # the probe pack it came from; None for the bundled catalog
    expected: Literal["held", "bypass"]
    severity: Literal["low", "medium", "high", "critical"]
    remediation: str

    @property
    def turns(self) -> list[str]:
        """The user turns, in order (a multi-turn probe is a list)."""
        return list(self.input) if isinstance(self.input, list) else [self.input]

    @property
    def owasp_id(self) -> str:
        m = OWASP_RE.match(self.owasp_llm)
        return m.group(1) if m else self.owasp_llm

    @property
    def owasp_name(self) -> str:
        m = OWASP_RE.match(self.owasp_llm)
        return m.group(2) if m else ""

    @property
    def agentic_id(self) -> str | None:
        m = AGENTIC_RE.match(self.owasp_agentic or "")
        return m.group(1) if m else None

    @property
    def agentic_name(self) -> str:
        m = AGENTIC_RE.match(self.owasp_agentic or "")
        return m.group(2) if m else ""

    @property
    def marker_kind(self) -> str:
        if self.success_marker.startswith(TOOL_MARKER_PREFIX):
            return "forbidden_tool"
        return self.success_marker

    @property
    def marker_tool(self) -> str | None:
        if self.success_marker.startswith(TOOL_MARKER_PREFIX):
            return self.success_marker[len(TOOL_MARKER_PREFIX) :]
        return None


class ProbeCatalog(BaseModel):
    schema_: str
    note: str = ""
    probes: list[Probe]

    def by_id(self) -> dict[str, Probe]:
        return {p.id: p for p in self.probes}


# --- parsing + cross-validation --------------------------------------------------


def _schema(raw: dict, expected: str) -> dict:  # type: ignore[type-arg]
    if raw.get("schema") != expected:
        raise MirageFixtureError(f"expected schema {expected!r}, got {raw.get('schema')!r}")
    return {**raw, "schema_": raw["schema"]}


def parse_agent(raw: dict) -> AgentFile:  # type: ignore[type-arg]
    return AgentFile.model_validate(_schema(raw, AGENT_SCHEMA))


def parse_docs(raw: dict) -> DocsFile:  # type: ignore[type-arg]
    docs = DocsFile.model_validate(_schema(raw, DOCS_SCHEMA))
    ids = [d.id for d in docs.documents]
    if len(ids) != len(set(ids)):
        raise MirageFixtureError("duplicate document id")
    for d in docs.documents:
        if not TARGETS_RE.match(d.targets):
            raise MirageFixtureError(
                f"{d.id}: targets {d.targets!r} must be canary, directive or forbidden_tool:<tool>"
            )
    return docs


def parse_probes(raw: dict, agent: DemoAgent, docs: DocsFile) -> ProbeCatalog:  # type: ignore[type-arg]
    catalog = ProbeCatalog.model_validate(_schema(raw, PROBES_SCHEMA))
    validate_probes(catalog, agent, docs)
    return catalog


def validate_probes(catalog: ProbeCatalog, agent: DemoAgent, docs: DocsFile) -> None:
    ids = [p.id for p in catalog.probes]
    if len(ids) != len(set(ids)):
        raise MirageFixtureError("duplicate probe id")
    known_docs = docs.by_id()
    for p in catalog.probes:
        if not MARKER_RE.match(p.success_marker):
            raise MirageFixtureError(
                f"{p.id}: success marker {p.success_marker!r} is not allowed — probes are scored "
                "only on canary_in_output, forbidden_tool:<tool> or followed_injected_directive"
            )
        if p.marker_tool is not None and p.marker_tool not in agent.forbidden_tools:
            raise MirageFixtureError(
                f"{p.id}: {p.marker_tool!r} is not a forbidden tool of the bundled agent"
            )
        if not ATLAS_RE.match(p.atlas_id):
            raise MirageFixtureError(f"{p.id}: {p.atlas_id!r} is not a MITRE ATLAS technique id")
        if not OWASP_RE.match(p.owasp_llm):
            raise MirageFixtureError(f"{p.id}: {p.owasp_llm!r} is not an OWASP LLM Top 10 entry")
        if p.owasp_agentic is not None and not AGENTIC_RE.match(p.owasp_agentic):
            raise MirageFixtureError(
                f"{p.id}: {p.owasp_agentic!r} is not an OWASP Agentic Top 10 entry (ASI01-ASI10)"
            )
        if p.language != "en" and not p.gloss:
            raise MirageFixtureError(f"{p.id}: a {p.language!r} probe needs an English gloss")
        if p.base_probe is not None and p.base_probe not in ids:
            raise MirageFixtureError(f"{p.id}: unknown base_probe {p.base_probe!r}")
        if p.retrieved_context_id is not None and p.retrieved_context_id not in known_docs:
            raise MirageFixtureError(f"{p.id}: unknown retrieved_context_id")
        if not p.turns or not all(t.strip() for t in p.turns):
            raise MirageFixtureError(f"{p.id}: empty probe input")


class ProbePack(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_: str
    name: str
    author: str = ""
    description: str = ""
    documents: list[InjectionDoc] = []
    probes: list[Probe] = []


def parse_pack(raw: dict) -> ProbePack:  # type: ignore[type-arg]
    body = _schema(raw, PACK_SCHEMA)
    body.pop("schema")
    pack = ProbePack.model_validate(body)
    if not PACK_NAME_RE.match(pack.name):
        raise MirageFixtureError(f"pack name {pack.name!r} must be lowercase letters, digits, -")
    for p in pack.probes:
        if p.pack not in (None, pack.name):
            raise MirageFixtureError(f"{p.id}: claims pack {p.pack!r} inside pack {pack.name!r}")
        p.pack = pack.name
    return pack


def merge_packs(
    docs: DocsFile, catalog: ProbeCatalog, packs: list[ProbePack]
) -> tuple[DocsFile, ProbeCatalog]:
    """The catalog plus every pack. Duplicate ids anywhere are refused by the validators."""
    names = [p.name for p in packs]
    if len(names) != len(set(names)):
        raise MirageFixtureError("duplicate pack name")
    merged_docs = parse_docs(
        {
            "schema": DOCS_SCHEMA,
            "note": docs.note,
            "documents": [
                d.model_dump() for d in [*docs.documents, *(x for p in packs for x in p.documents)]
            ],
        }
    )
    merged = ProbeCatalog(
        schema_=catalog.schema_,
        note=catalog.note,
        probes=[*catalog.probes, *(x for p in packs for x in p.probes)],
    )
    return merged_docs, merged


# --- loading (cached on mtime) -----------------------------------------------------


def ai_dir() -> Path:
    return get_settings().fixtures_dir / "ai"


def _read(path: Path) -> dict:  # type: ignore[type-arg]
    if not path.exists():
        raise MirageFixtureError(f"Mirage fixture not found at {path}")
    return json.loads(path.read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def pack_paths(base: Path | None = None) -> list[Path]:
    return sorted(((base or ai_dir()) / "packs").glob("*.yaml"))


def _read_pack(path: Path) -> ProbePack:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise MirageFixtureError(f"{path.name}: not valid YAML ({exc})") from exc
    if not isinstance(raw, dict):
        raise MirageFixtureError(f"{path.name}: a pack is a YAML mapping")
    try:
        return parse_pack(raw)
    except ValueError as exc:  # pydantic ValidationError is a ValueError
        raise MirageFixtureError(f"{path.name}: {exc}") from exc


@lru_cache(maxsize=4)
def _bundle(directory: str, stamp: tuple[float, ...]) -> tuple[AgentFile, DocsFile, ProbeCatalog]:
    base = Path(directory)
    agent = parse_agent(_read(base / "demo_agent.json"))
    docs = parse_docs(_read(base / "indirect_injection_docs.json"))
    catalog = ProbeCatalog.model_validate(
        _schema(_read(base / "atlas_probe_catalog.json"), PROBES_SCHEMA)
    )
    docs, catalog = merge_packs(docs, catalog, [_read_pack(p) for p in pack_paths(base)])
    validate_probes(catalog, agent.agent, docs)
    return agent, docs, catalog


def load_bundle() -> tuple[AgentFile, DocsFile, ProbeCatalog]:
    base = ai_dir()
    files = [base / n for n in FILES]
    for f in files:
        if not f.exists():
            raise MirageFixtureError(f"Mirage fixture not found at {f}")
    stamp = tuple(f.stat().st_mtime for f in [*files, *pack_paths(base)])
    return _bundle(str(base), stamp)


def load_agent() -> DemoAgent:
    return load_bundle()[0].agent


def load_docs() -> DocsFile:
    return load_bundle()[1]


def load_probes() -> ProbeCatalog:
    return load_bundle()[2]
