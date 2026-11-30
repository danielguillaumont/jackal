# Jackal — M8: The Modern Kill Chain (build-plan addendum)

Extends `JACKAL_BUILD_PLAN.md`. Same stack, workflow, and `CLAUDE.md` §2 safety invariants. This milestone adds modern, identity-centric attack-chain **emulation** and **detection** — the 2026 threat surface (AiTM / token theft, device-code phishing, OAuth consent phishing) that dominates cloud intrusions.

## Scope

Build on top of the existing Norman + Bianca modules. Three new fixtures are provided — **do not author their content; load and wire them up**:
- `fixtures/attack_chains.json` — multi-stage, ATT&CK-mapped chains (all emulated).
- `fixtures/identity_detections.json` — KQL / Sigma / Entra ID Protection detections.
- `fixtures/synthetic_signin_events.json` — synthetic Entra/M365 logs so detections fire offline.

## Safety invariants for M8 (hard — extends `CLAUDE.md` §2)

- **No live token theft.** No stage stands up a reverse proxy, relays authentication, requests/redeems a real device code, creates a real app registration/consent, or captures a real token or cookie. Every token-theft stage is `emulated: true` and only emits a synthetic event into the local log store.
- **No real tenant interaction.** M8 never calls Microsoft Graph, Entra, or any real IdP. The only "logs" are the synthetic fixtures.
- A test MUST assert that no M8 code path performs an outbound auth/token request and that every chain stage marked `emulated: true` has no real side effect.

## What to build

1. **Chain engine** (`backend/app/modules/norman/chains.py` or a new `modules/killchain/`)
   - Load `attack_chains.json`; model a chain as ordered stages with ATT&CK IDs and `emulated` flags.
   - A gated "run chain (emulated)" action that walks the stages, and for each emulated stage appends the matching synthetic event(s) from `synthetic_signin_events.json` to a local log store (a table/collection), then audits the run. No external calls.

2. **Identity detection layer** (extend Bianca)
   - Load `identity_detections.json`. For each detection, store the KQL (joined from the `kql` lines), the mapped Entra ID Protection risk names, and the structured Sigma rule (serialize to YAML + validate, as in M5).
   - Implement a small local evaluator that runs each detection's logic against the synthetic log store and shows which events it fires on (the positives in the fixtures should fire; negatives should not). The KQL strings are displayed as the "production query"; the local evaluator reproduces their intent against the in-memory events for the offline demo.
   - Map each chain stage → its detection(s) via the `detection_ids` in `attack_chains.json`.

3. **Coverage + chain views** (frontend)
   - A chain view: stages left-to-right, each showing its ATT&CK ID, the emulated action, and — on the blue side — the detection that catches it, the Entra ID Protection risk name, and the KQL.
   - Extend the ATT&CK coverage heatmap to include the new technique IDs (T1557, T1550.004, T1528, T1078.004, T1114.002).

4. **Debrief upgrade**
   - Add audience variants to the generated report: **technical**, **executive**, and **legal/authorization** (scope + commission reference + audit-chain hash). Keeps the existing metrics.

5. **Tests**
   - Chain run is gated + audited; emulated stages produce synthetic events and no external calls (assert this).
   - Each detection fires on its fixture positives and not on negatives.
   - Every serialized Sigma rule is valid YAML.
   - Coverage heatmap includes the new techniques.

## ATT&CK techniques introduced

T1557 (Adversary-in-the-Middle), T1550.004 (Web Session Cookie), T1539 (Steal Web Session Cookie), T1528 (Steal Application Access Token), T1078.004 (Valid Accounts: Cloud Accounts), T1114.002 (Remote Email Collection).

## Positioning note (for README / interview)

Jackal does not compete with CALDERA / Atomic Red Team on host-level TTP execution, and it is not a delivery-only phish tool. It owns the **human + identity** attack-emulation lane, governed by the authorization spine and mirrored by detection, fully offline and auditable — and it exports ATT&CK Navigator layers so it interoperates with that ecosystem rather than replacing it.

## Roadmap (not this milestone)

- ATT&CK Navigator JSON export of exercised techniques.
- Optional local-LLM (Ollama) assist for pretext + report drafting — gated, audited, authorized-only, simulation copy only.
- AI red teaming module (MITRE ATLAS / PyRIT / Garak, prompt-injection of AI agents) — a strong future direction, tracked separately to avoid diluting focus.
