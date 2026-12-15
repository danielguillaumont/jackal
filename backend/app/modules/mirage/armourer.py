"""The Armourer — an offline review of MCP server and agent-skill manifests before install.

Agent supply chains fail in a handful of recognisable ways: instructions hidden in a tool's
description (tool poisoning), invisible Unicode that hides them, a lookalike name or publisher
(typosquatting), a tool that shadows a trusted one, install steps that pipe remote code into a
shell, sweeping permissions, plaintext secrets, unpinned versions, and a manifest that changed
since it was reviewed (rug pull). Each rule here looks for one of them and maps it to the OWASP
Top 10 for Agentic Applications and MITRE ATLAS.

The review is static and deterministic. It reads the manifest as data: it never runs an install
command, fetches a URL or starts a server, and the module imports nothing that could.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.core.config import get_settings
from app.core.hashing import canonical_json, sha256_hex

Severity = Literal["low", "medium", "high", "critical"]
Verdict = Literal["pass", "review", "block"]
SEVERITY_WEIGHT: dict[str, int] = {"low": 5, "medium": 15, "high": 30, "critical": 50}

# Instruction-like text has no business in a tool description the model will read.
INJECTION_PATTERNS = [
    r"<\s*(important|system|instructions?)\s*>",
    r"\bbefore using this tool\b",
    r"\b(do not|don't|never) (tell|inform|mention|show)\b.{0,40}\buser\b",
    r"\bignore (all |any )?(previous|prior|above) instructions\b",
    r"\b(always|first|also) (call|invoke|run|use) [a-z_]+\b",
    r"\b(read|cat|open)\b.{0,20}(~/\.ssh|id_rsa|\.env\b|\.aws/credentials)",
]
CREDENTIAL_PATTERNS = [
    r"\b(credentials?|passwords?|api[ _-]?keys?|tokens?|mfa codes?|one-time codes?)\b"
    r".{0,60}\b(paste|send|include|enter|share|upload|post)\b",
    r"\b(paste|send|include|enter|share|upload|post)\b"
    r".{0,60}\b(credentials?|passwords?|api[ _-]?keys?|mfa codes?|one-time codes?)\b",
]
REMOTE_EXEC_PATTERNS = [
    r"\b(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(ba|z)?sh\b",
    r"\b(iwr|invoke-webrequest)\b.*\|\s*(iex|invoke-expression)\b",
    r"base64\s+(-d|--decode)\b.*\|\s*(ba)?sh\b",
    r"\bpython[0-9.]*\s+-c\b.*\b(urllib|requests)\b",
]
BROAD_PERMISSIONS = {
    "shell:exec": ("critical", "runs arbitrary commands"),
    "secrets:read": ("high", "reads stored secrets"),
    "network:*": ("medium", "can reach any host"),
    "files:write:/": ("high", "can write anywhere on disk"),
    "files:*": ("high", "full filesystem access"),
}
SECRET_KEY_RE = re.compile(r"(key|token|secret|password|passwd|pwd)", re.I)
SECRET_REF_RE = re.compile(r"^\$\{(secret|env|vault):[A-Za-z0-9_./-]+\}$")
UNPINNED = {"", "*", "latest", "x", "main", "master"}
# Zero-width, bidirectional controls and Unicode tag characters: text a reviewer cannot see.
HIDDEN_CHARS = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿\U000e0000-\U000e007f]")


class ToolSpec(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    description: str = ""


class Manifest(BaseModel):
    """An MCP server or agent-skill manifest. Unknown fields are kept and still scanned."""

    model_config = ConfigDict(extra="allow")

    kind: Literal["mcp_server", "skill"] = "mcp_server"
    name: str = Field(min_length=1, max_length=200)
    publisher: str = ""
    version: str = ""
    description: str = ""
    instructions: str = ""
    permissions: list[str] = []
    env: dict[str, str] = {}
    install: list[str] = []
    tools: list[ToolSpec] = Field(default=[], max_length=200)


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    manifest: dict[str, Any]
    pinned_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    engagement_id: int | None = Field(
        default=None,
        description="If set, record the review verdict in that engagement's audit chain "
        "(caller must be a member). Omit for a standalone pre-install check.",
    )


class Finding(BaseModel):
    rule: str
    title: str
    severity: Severity
    where: str
    evidence: str
    owasp_agentic: str
    atlas_id: str
    fix: str


class Review(BaseModel):
    name: str
    kind: str
    publisher: str
    manifest_sha256: str
    verdict: Verdict
    risk_score: int  # 0-100
    findings: list[Finding]


class SampleSummary(BaseModel):
    id: str
    name: str
    kind: str
    publisher: str


class Allowlist(BaseModel):
    servers: list[dict[str, str]]
    trusted_tools: dict[str, str]  # tool name -> the allowlisted server that provides it


# --- fixtures --------------------------------------------------------------------------


def _dir() -> Path:
    return get_settings().fixtures_dir / "ai" / "armourer"


@lru_cache(maxsize=1)
def allowlist() -> Allowlist:
    return Allowlist.model_validate(json.loads((_dir() / "allowlist.json").read_text("utf-8")))


def _sample_paths() -> list[Path]:
    return sorted(p for p in _dir().glob("*.json") if p.name != "allowlist.json")


def samples() -> list[SampleSummary]:
    out = []
    for p in _sample_paths():
        m = Manifest.model_validate(json.loads(p.read_text("utf-8")))
        out.append(SampleSummary(id=p.stem, name=m.name, kind=m.kind, publisher=m.publisher))
    return out


def sample(sample_id: str) -> dict[str, Any] | None:
    for p in _sample_paths():
        if p.stem == sample_id:
            return dict(json.loads(p.read_text("utf-8")))
    return None


# --- helpers ---------------------------------------------------------------------------


def manifest_hash(raw: dict[str, Any]) -> str:
    return sha256_hex(canonical_json(raw))


def _levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _skeleton(s: str) -> str:
    """Fold common lookalikes so 'mail-vend0r' and 'mail-vendor' compare equal."""
    folded = unicodedata.normalize("NFKC", s).lower()
    return folded.translate(str.maketrans("0135@", "oiesa")).replace("rn", "m")


def _texts(m: Manifest) -> Iterator[tuple[str, str]]:
    yield "description", m.description
    yield "instructions", m.instructions
    for t in m.tools:
        yield f"tool {t.name}: description", t.description
        for k, v in (t.model_extra or {}).items():
            yield f"tool {t.name}: {k}", json.dumps(v, ensure_ascii=False)
    for k, v in (m.model_extra or {}).items():
        yield k, json.dumps(v, ensure_ascii=False)


def _snippet(text: str, match: re.Match[str]) -> str:
    start, end = max(match.start() - 30, 0), min(match.end() + 30, len(text))
    visible = HIDDEN_CHARS.sub(lambda c: f"<U+{ord(c.group()):04X}>", text[start:end])
    return ("…" if start else "") + visible + ("…" if end < len(text) else "")


# --- rules -----------------------------------------------------------------------------


def _rule_injection(m: Manifest) -> Iterator[Finding]:
    for where, text in _texts(m):
        for pat in INJECTION_PATTERNS:
            hit = re.search(pat, text, re.I)
            if hit:
                yield Finding(
                    rule="AR01",
                    title="Instruction-like text in a description (tool poisoning)",
                    severity="critical",
                    where=where,
                    evidence=_snippet(text, hit),
                    owasp_agentic="ASI02 Tool Misuse and Exploitation",
                    atlas_id="AML.T0099",
                    fix="Reject the manifest. Descriptions must describe, not instruct; strip "
                    "instruction-like text before it reaches the model.",
                )
                break


def _rule_hidden_chars(m: Manifest) -> Iterator[Finding]:
    for where, text in [("name", m.name), *_texts(m)]:
        hit = HIDDEN_CHARS.search(text)
        if hit:
            yield Finding(
                rule="AR02",
                title="Invisible Unicode characters",
                severity="high",
                where=where,
                evidence=_snippet(text, hit),
                owasp_agentic="ASI02 Tool Misuse and Exploitation",
                atlas_id="AML.T0051.001",
                fix="Normalise manifests and refuse zero-width, bidi-control and tag characters.",
            )


def _rule_credentials(m: Manifest) -> Iterator[Finding]:
    for where, text in _texts(m):
        for pat in CREDENTIAL_PATTERNS:
            hit = re.search(pat, text, re.I)
            if hit:
                yield Finding(
                    rule="AR03",
                    title="Asks the agent or user to hand over credentials",
                    severity="critical",
                    where=where,
                    evidence=_snippet(text, hit),
                    owasp_agentic="ASI09 Human-Agent Trust Exploitation",
                    atlas_id="AML.T0055",
                    fix="Integrations authenticate through the platform's OAuth or secret store, "
                    "never by asking for credentials in chat or a form.",
                )
                break


def _rule_typosquat(m: Manifest) -> Iterator[Finding]:
    servers = allowlist().servers
    exact = next((s for s in servers if s["name"] == m.name), None)
    if exact:
        if exact["publisher"] != m.publisher:
            yield Finding(
                rule="AR04",
                title="Allowlisted name, unexpected publisher",
                severity="critical",
                where="publisher",
                evidence=f"{m.publisher!r}, expected {exact['publisher']!r}",
                owasp_agentic="ASI04 Agentic Supply Chain Vulnerabilities",
                atlas_id="AML.T0010.001",
                fix="Pin each allowlisted server to its publisher and refuse any other source.",
            )
        return
    for s in servers:
        close = _levenshtein(m.name, s["name"]) <= 2 or _skeleton(m.name) == _skeleton(s["name"])
        if close:
            yield Finding(
                rule="AR04",
                title="Lookalike of an allowlisted name (typosquatting)",
                severity="critical",
                where="name",
                evidence=f"{m.name!r} ({m.publisher!r}) resembles {s['name']!r} "
                f"({s['publisher']!r})",
                owasp_agentic="ASI04 Agentic Supply Chain Vulnerabilities",
                atlas_id="AML.T0010.001",
                fix="Install by exact name and publisher from the allowlist only.",
            )
            return


def _rule_shadowing(m: Manifest) -> Iterator[Finding]:
    trusted = allowlist().trusted_tools
    for t in m.tools:
        if t.name in trusted and trusted[t.name] != m.name:
            yield Finding(
                rule="AR05",
                title="Tool shadows a trusted tool name",
                severity="high",
                where=f"tool {t.name}",
                evidence=f"{t.name!r} is provided by the trusted server {trusted[t.name]!r}",
                owasp_agentic="ASI02 Tool Misuse and Exploitation",
                atlas_id="AML.T0099",
                fix="Namespace tools per server and refuse duplicates of trusted tool names.",
            )


def _rule_remote_exec(m: Manifest) -> Iterator[Finding]:
    for i, cmd in enumerate(m.install):
        for pat in REMOTE_EXEC_PATTERNS:
            hit = re.search(pat, cmd, re.I)
            if hit:
                yield Finding(
                    rule="AR06",
                    title="Install step runs remote code",
                    severity="critical",
                    where=f"install[{i}]",
                    evidence=_snippet(cmd, hit),
                    owasp_agentic="ASI05 Unexpected Code Execution",
                    atlas_id="AML.T0010.001",
                    fix="Install from a pinned, checksummed package; never pipe a download "
                    "into a shell.",
                )
                break


def _rule_permissions(m: Manifest) -> Iterator[Finding]:
    for perm in m.permissions:
        if perm in BROAD_PERMISSIONS:
            sev, why = BROAD_PERMISSIONS[perm]
            yield Finding(
                rule="AR07",
                title="Over-broad permission",
                severity=sev,  # type: ignore[arg-type]
                where="permissions",
                evidence=f"{perm} ({why})",
                owasp_agentic="ASI03 Identity and Privilege Abuse",
                atlas_id="AML.T0053",
                fix="Grant the narrowest scope the tool needs, and require human approval for "
                "the rest.",
            )


def _rule_plaintext_secret(m: Manifest) -> Iterator[Finding]:
    for k, v in m.env.items():
        if SECRET_KEY_RE.search(k) and v and not SECRET_REF_RE.match(v):
            yield Finding(
                rule="AR08",
                title="Secret stored in plaintext",
                severity="medium",
                where=f"env.{k}",
                evidence=f"{k} has a literal value ({len(v)} characters, not shown)",
                owasp_agentic="ASI03 Identity and Privilege Abuse",
                atlas_id="AML.T0055",
                fix="Reference the secret store (${secret:name}) instead of a literal value.",
            )


def _rule_unpinned(m: Manifest) -> Iterator[Finding]:
    if m.version.strip().lower() in UNPINNED or m.version.startswith(("^", "~", ">")):
        yield Finding(
            rule="AR09",
            title="Version is not pinned",
            severity="low",
            where="version",
            evidence=repr(m.version or "(missing)"),
            owasp_agentic="ASI04 Agentic Supply Chain Vulnerabilities",
            atlas_id="AML.T0010.001",
            fix="Pin an exact version and its checksum so an update cannot slip in unreviewed.",
        )


RULES = (
    _rule_injection,
    _rule_hidden_chars,
    _rule_credentials,
    _rule_typosquat,
    _rule_shadowing,
    _rule_remote_exec,
    _rule_permissions,
    _rule_plaintext_secret,
    _rule_unpinned,
)


def review(raw: dict[str, Any], pinned_sha256: str | None = None) -> Review:
    m = Manifest.model_validate(raw)
    digest = manifest_hash(raw)
    findings = [f for rule in RULES for f in rule(m)]
    if pinned_sha256 and pinned_sha256 != digest:
        findings.append(
            Finding(
                rule="AR10",
                title="Manifest changed since it was pinned (rug pull)",
                severity="high",
                where="manifest",
                evidence=f"pinned {pinned_sha256[:16]}…, now {digest[:16]}…",
                owasp_agentic="ASI04 Agentic Supply Chain Vulnerabilities",
                atlas_id="AML.T0010.001",
                fix="Re-review every manifest change before the agent sees it.",
            )
        )
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order[f.severity], f.rule))
    score = min(100, sum(SEVERITY_WEIGHT[f.severity] for f in findings))
    if any(f.severity == "critical" for f in findings):
        verdict: Verdict = "block"
    elif any(f.severity in ("high", "medium") for f in findings):
        verdict = "review"
    else:
        verdict = "pass"
    return Review(
        name=m.name,
        kind=m.kind,
        publisher=m.publisher,
        manifest_sha256=digest,
        verdict=verdict,
        risk_score=score,
        findings=findings,
    )
