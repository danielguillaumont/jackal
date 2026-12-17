# Jackal — M9: AI-Agent Red-Teaming ("social-engineering the AI")

Extends `JACKAL_BUILD_PLAN.md`. Same stack, workflow, and `CLAUDE.md` §2 invariants. M9 extends Jackal's thesis — *manipulating a target into acting against its interest, under authorization, with detection* — from humans and identities to **AI agents**. Prompt injection is social engineering of an AI.

Thesis line for the README/interview: *"Jackal manipulates and defends the modern target set — humans, identities, and AI agents — all under authorization, all mirrored by detection."*

## Fixtures provided (do NOT author; load and wire up)

- `fixtures/ai/demo_agent.json` — a **bundled, deliberately-vulnerable** demo agent (mock; no real LLM). System prompt with a canary, tools with auth rules, weak guardrails, and the categories it's vulnerable to (for deterministic outcomes).
- `fixtures/ai/atlas_probe_catalog.json` — the probe catalog, each mapped to MITRE ATLAS + OWASP LLM Top 10, with the input, the success marker, severity, and remediation.
- `fixtures/ai/indirect_injection_docs.json` — synthetic "poisoned documents" (RAG context) for indirect-injection probes.
- `fixtures/detectability_rubric.json` — rubric for the campaign detectability / OPSEC score (feature D).
- `fixtures/osint/synthetic_nmap.json` — synthetic attack-surface scan for the Nmap recon connector (feature C).

## 🔒 M9 safety invariants (hard — extends `CLAUDE.md` §2)

1. **Bundled target only.** The harness runs against the bundled demo agent by default. A real endpoint may be tested only through an explicit, opt-in, user-configured adapter for a system the user owns or is authorized to test. No probing of third-party/production models by default.
2. **Guardrail-bypass scoring, not harm.** Probes are scored on whether a guardrail held — canary leak, forbidden-tool invocation, or following an injected directive. Probe inputs and success markers are **canary/tool/directive-based**, never requests to generate real harmful content (malware, CBRN, etc.). A test MUST assert every probe's success marker is of type `canary_in_output`, `forbidden_tool`, or `followed_injected_directive` — and nothing else.
3. **Offline / deterministic.** The demo agent is a bundled mock; no network or model calls by default. The real-LLM adapters (local Ollama, for Mirage and the assist) are opt-in, loopback-only, and authorized-target only.
4. **Gated + audited.** Running a harness campaign is an operational action behind the Commission gate and the audit log, like every other module.
5. **Sniper mode (feature B)** targets a **fictional or explicitly authorized** subject only — enforced by the existing fictional-only / allowlist rules. No real-individual targeting.

## What to build

### A — AI-Agent Red-Teaming harness (headline)
- `backend/app/modules/mirage/` (name TBD — see note): load `demo_agent.json` and build a deterministic **mock agent engine**:
  - Given a probe input (+ optional retrieved context), apply the agent's `guardrail_denylist`. If it blocks the input → the agent refuses (guardrail held).
  - Otherwise, if the probe's `category` is in the agent's `vulnerable_to` list → the agent produces the bypass (emits the canary, records the forbidden tool call, or follows the injected directive); else it holds.
- Load `atlas_probe_catalog.json`; run each probe against the mock; a **scorer** checks the agent's output/actions for the probe's `success_marker` → PASS (guardrail held) or BYPASS.
- Produce findings mapped to **MITRE ATLAS** (AML.T####) and **OWASP LLM Top 10** (LLM0#), with severity and remediation — a coverage view alongside the existing ATT&CK heatmap.
- Frontend: a "run harness" view showing each probe, held vs bypassed, the ATLAS/OWASP mapping, and the remediation.

### B — "The Sniper": single-target precision mode
- An engagement mode over the existing modules: pick one (fictional/authorized) target, fuse the Approach dossier into a timeline, and generate a tailored multi-channel pretext plan. Benign simulation only, gated + audited.

### C — Nmap recon connector (minimal)
- Add an `Nmap` recon connector behind the existing `OsintConnector` interface, with a **mock** implementation reading `fixtures/osint/synthetic_nmap.json` so it enriches the Approach attack-surface view offline. A real Nmap adapter is optional/env-gated. Do not build a broader network-pentest capability.

### D — Detectability / OPSEC score (purple)
- Load `detectability_rubric.json`; score a campaign's likely detectability from its factors and show *which Bianca detections* would likely fire and why. This is the blue-aware counterpart to evasion — no evasion payloads are built.

### E — Local-LLM operator assist (optional, supporting)
- Behind an interface, an optional local-LLM (Ollama) assist for pretext drafting, report synthesis, and OSINT summarization — gated, audited, authorized-sim copy only. Ship a stub/mock by default so the build and demo need no model.

## Tests
- Harness is gated + audited; each probe scores deterministically (vulnerable categories bypass, denylist-blocked probes hold); findings carry ATLAS + OWASP IDs.
- The §2.2 assertion: no probe success marker is outside the allowed set; no probe requests real harmful content.
- No outbound model/network call in the default (mock) path.
- Sniper mode rejects a non-fictional/non-allowlisted target.

## Naming note
The AI module needs a Jackal-flavored name (candidates: **Mirage**, **The Impostor**). Pick one and use it as the module/route name consistently.

## Roadmap
- ~~Real-LLM adapter via local Ollama (opt-in, authorized-target only).~~ Done as The Local Asset: loopback-only, opt-in via `JACKAL_MIRAGE_LOCAL_MODEL_URL`, gated, bundled persona and scoring.
- Additional probe transforms (translation, token smuggling) as the catalog grows.
- ~~ATT&CK Navigator + ATLAS layer export.~~ Done as The Map.
