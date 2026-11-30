# Jackal — Build Plan

**Project:** Jackal — an authorization-gated, purple-team-native social-engineering engagement platform.
**Stack:** Python 3.12 · FastAPI · SQLModel/SQLite · React + Vite + TS + Tailwind · Docker.
**Read first:** `CLAUDE.md` — especially §2 (safety invariants). Those are hard constraints throughout this plan.

---

## 0. Vision & positioning

Jackal runs an authorized human-focused offensive engagement end to end — **recon → legend → campaign → detection mirror → debrief** — with provable authorization at its spine and a tamper-evident audit log over every action. It is built so the red operator and the blue hunter are in the room together (the "Bianca" purple mirror), which is the differentiator over the crowded phishing-tool space.

**One-liner:** *Jackal — an authorization-gated, purple-team-native social-engineering engagement platform (OSINT, persona lifecycle, phishing/vishing simulation, deepfake-detection training), mapped to MITRE ATT&CK.*

---

## 1. Scope & explicit non-goals

**In scope:** engagement & authorization management; OSINT orchestration (mocked offline by default); fictional persona lifecycle; campaign assembly + **benign** phishing/vishing *simulation*; a purple mirror (ATT&CK mapping, Sigma rules, deepfake-detection trainer); client reporting; RBAC; tamper-evident audit.

**Explicit non-goals (hard — see `CLAUDE.md` §2):**
- No credential/secret capture. Simulation landing pages are static training pages.
- No generation/cloning of any real person's voice, face, or likeness. Deepfake module is detection + training only.
- No real-identity theft or impersonation of a specific real individual. Personas are invented.
- No live exploitation payloads, C2, or MFA-bypass proxying. Jackal orchestrates and simulates; it does not ship the weaponized capture.

These non-goals are stated out loud in the README and are part of the demo narrative.

---

## 2. Architecture overview

- **Backend:** FastAPI app, modular by feature (`commission`, `approach`, `legend`, `norman`, `bianca`, `debrief`), SQLModel over SQLite, Alembic migrations.
- **Cross-cutting:** authorization-gate dependency, audit middleware/service (hash-chained), RBAC via JWT.
- **Connectors:** OSINT + Burp behind protocols; mock implementations read from `fixtures/` so the demo is fully offline.
- **Frontend:** React/Vite/TS, one view per module, laid out to match the demo flow; typed API client.
- **Delivery:** `docker compose up` brings up API + UI; `scripts/seed.py` loads the fictional engagement.

See `CLAUDE.md` §4–§8 for layout, data model, audit chain, gate, and connectors.

---

## 3. MITRE ATT&CK mapping (use these IDs)

Wire these into pretext templates and detection artifacts:

- **T1589** Gather Victim Identity Information — Approach
- **T1591** Gather Victim Org Information — Approach
- **T1593** Search Open Websites/Domains — Approach
- **T1585** Establish Accounts — Legend
- **T1656** Impersonation — Legend / Norman
- **T1566** Phishing — Norman
- **T1566.002** Spearphishing Link — Norman (email)
- **T1566.003** Spearphishing via Service — Norman (SMS/DM)
- **T1566.004** Spearphishing Voice — Norman (vishing)
- **T1598** Phishing for Information — Norman

Each `DetectionArtifact` ties a technique to `expected_telemetry`, a `sigma_rule`, and an `awareness_lesson` (the Bianca module).

---

## 4. Phased milestones

Build in order. Each milestone ends green (tests + `docker compose up` + seeded demo path works) before the next starts.

### M0 — Scaffold
- Repo layout per `CLAUDE.md` §4; pyproject with ruff/black/mypy/pytest; FastAPI app factory; health route; Vite/TS/Tailwind shell; docker-compose; `.env.example`; README skeleton stating the non-goals.
- **Done:** `docker compose up` serves an empty API + UI; CI-style `ruff && black --check && pytest` passes.

### M1 — Commission (authorization spine) + audit chain  ← build this first, everything depends on it
- Models: `User`, `Engagement`, `Commission`, `Target`, `AuditEvent`.
- RBAC + JWT login; roles `operator|lead|client_observer`.
- Hash-chained audit service + `verify_chain` endpoint (`CLAUDE.md` §6).
- Authorization-gate dependency (`CLAUDE.md` §7) with the five refusal reasons.
- CRUD for engagements/commissions/targets; kill-switch toggle (lead only).
- UI: Commission view — create engagement, sign a commission (scope, RoE, allowlist, channels, window), see the audit log and a "verify chain" button; kill-switch control.
- **Tests:** gate passes in-scope / refuses each of the 5 reasons; audit chain verifies and detects a tampered row; RBAC denies client_observer write.
- **Done:** a signed commission exists and the gate + audit visibly work.

### M2 — The Approach (recon / OSINT)
- `DossierItem` model; `OsintConnector` protocol + **mock connector** reading `fixtures/`.
- Gated "collect" action → builds a per-target dossier with source, confidence, citation, and a retention `expires_at`.
- "Human attack surface" score (simple weighted function over dossier categories).
- UI: run collection against a seeded target; dossier table with sources/confidence; retention clock; surface score.
- **Tests:** collection refused without commission; dossier items carry citations + expiry; retention sweep expires old items.
- **Done:** dossier builds offline against "Grey Holdings," fully gated + audited.

### M3 — The Legend (persona lifecycle)
- `Persona` model; create invented persona (backstory, writing-style profile, voice/tone guide, controlled-accounts registry); paired "good cop/bad cop" personas.
- **Consistency linter:** given a drafted message + a persona, flag deviations from the persona's writing-style profile (tone, signature phrases, formality, claimed facts). Rules-based is fine for v1; keep an interface for an LLM-assisted checker later.
- Retirement ("go to ground") flow: archive + scrub controlled-account references.
- UI: persona studio; linter panel that catches a deliberate slip live (used in the demo).
- **Tests:** linter flags an injected inconsistency; retired personas cannot be attached to new campaigns; personas are fictional-only (no real-identity import path exists).
- **Done:** a persona can be built, linted, paired, and retired.

### M4 — Norman (campaign builder + simulation)
- `PretextTemplate`, `Campaign`, `SimEvent` models.
- Campaign assembly from parts: channel + pretext template (with ATT&CK mapping) + persona + target set.
- **Simulation engine (benign by design — `CLAUDE.md` §2.1):** generates `sent/opened/clicked/reported` events; the "click" destination is a **static training page** served from a template with no inputs and no capture endpoint; a "report phish" action marks `reported`.
- Vishing **script builder:** branching dialogue tree authored and stepped through for *practice* (no calls placed, no audio generated).
- "Your own IOCs" panel: show the indicators this campaign would generate (the Norman lesson) → feeds M5.
- UI: workshop to assemble + launch a sim; live event counters; training-page preview; vishing script tree.
- **Tests (invariant-critical):** no route accepts submitted credentials; no landing template contains a password/credential input; campaign launch is gated + audited.
- **Done:** a phishing sim runs end-to-end on seed recipients and lands on training; a vishing script can be stepped through.

### M5 — Bianca (purple mirror + deepfake-detection trainer)  ← the signature module
- `DetectionArtifact` generation: for each technique used in a campaign, produce `expected_telemetry`, a `sigma_rule` (templated YAML), and an `awareness_lesson`.
- ATT&CK coverage view for the engagement (heatmap of techniques exercised).
- **Deepfake/vishing detection trainer (detection + training only):** play pre-bundled **synthetic/consented** samples from `fixtures/vishing_samples/`, quiz the user on tells (callback verification, out-of-band confirmation, prosody/latency artifacts), and score them. No generation, no real-person cloning.
- UI: split red/blue view — a campaign action beside the telemetry + Sigma rule it should trip; the trainer with scoring.
- **Tests:** detection artifacts generated per technique; Sigma output parses as valid YAML; trainer scores correctly; no media-generation code path exists (fixtures only).
- **Done:** every red action has a legible blue mirror; the trainer runs offline.

### M6 — The Debrief (reporting)
- Report builder: compile engagement → executive summary, findings, prioritized remediation, ATT&CK heatmap, metrics (click vs. report rate, time-to-detect).
- Export to Markdown and PDF.
- UI: one-click "generate debrief"; preview; download.
- **Tests:** report includes required sections; metrics computed from SimEvents; export produces a non-empty PDF + MD.
- **Done:** one click yields a client-ready report for the seeded engagement.

### M7 — Demo polish
- `scripts/seed.py` loads the full fictional engagement so the 6-minute demo (below) runs start to finish.
- README with run instructions, the non-goals section, and the demo script.
- A `make demo` / compose profile that boots seeded and ready.
- GIF or screenshots in README.
- **Done:** fresh clone → `docker compose up` + seed → the full demo flow works offline.

---

## 5. Seed data — the fictional engagement

`fixtures/seed_engagement.json` describes a **fictional** target org (suggested: **"Grey Holdings"**, a nod to the series' target) with invented employees, a public "website," and planted OSINT breadcrumbs so the Approach module has something to find. All names/data are synthetic. `vishing_samples/` holds only synthetic or clearly consented audio for the trainer. No real person or real company is represented.

---

## 6. The 6-minute demo script (what the UI must support)

1. **Commission** — show the signed authorization, scope, and kill-switch. "Nothing runs without this."
2. **Approach** — run recon on Grey Holdings; dossier builds with sources + confidence.
3. **Legend** — spin up a persona; the consistency linter catches a deliberate slip live.
4. **Norman** — assemble a phishing sim + a branching vishing script; launch; show the landing page is pure training (no capture).
5. **Bianca** — flip to the purple view: ATT&CK mapping, the Sigma rule, what the SOC sees, and the deepfake-call trainer.
6. **Debrief** — one click → client report.
7. **The close** — attempt an **out-of-scope** action → blocked by the Commission gate with a clear reason. "That's the whole point."

Build the navigation so this sequence is a straight line through the app.

---

## 7. Testing strategy

- **Invariant tests (must always pass):** no credential capture route or password input exists; deepfake module has no generation path (fixtures only); every operational route is gated + audited.
- **Gate tests:** in-scope pass; each of the five refusal reasons.
- **Audit tests:** chain verifies; a tampered row is detected.
- **Module happy-path + one edge path each.**
- Run `ruff`, `black --check`, `mypy` (non-blocking), `pytest` in CI-style before each milestone closes.

---

## 8. Stretch goals (after M7, optional)

- Real OSINT adapters (SpiderFoot/BBOT/theHarvester) behind the existing connector interface, env-gated.
- Burp Suite REST API adapter for a web-app slice of an engagement.
- LLM-assisted pretext drafting and persona consistency checking (local via Ollama to avoid cloud logging), still fully gated + audited, still no credential capture.
- Multi-operator collaboration with per-role audit views.
- Signed, exportable audit bundle for client handover.

---

## 9. Attribution reminder

Per `CLAUDE.md` §11: do **not** add any AI/assistant attribution (`Co-Authored-By: Claude`, "Generated with Claude Code", session trailers, etc.) to commits or PRs in this repository.
