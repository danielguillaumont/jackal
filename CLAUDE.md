# CLAUDE.md — Jackal

Guidance for Claude Code working in this repository. **Read this file fully before writing any code.** It defines what Jackal is, the non-negotiable safety invariants, the stack, the layout, and the conventions for this repo.

---

## 1. What Jackal is

Jackal is an **authorization-gated, purple-team-native social-engineering engagement platform** for professional red teams operating in regulated environments. It runs a human-focused offensive engagement end to end:

> **recon → legend → campaign → detection mirror → debrief**

…with **provable authorization** at its spine and a **tamper-evident audit log** recording every operational action.

It is themed on *The Day of the Jackal*: disciplined, bespoke, compartmentalized — and never operating without a signed commission. It is **not** "a phishing kit." It is the operator's console for the whole craft, built so the red operator and the blue hunter ("Bianca") are in the room together.

**Target users:** authorized red/purple-team operators and the clients who commission them.

---

## 2. 🔒 Non-negotiable safety invariants — read before anything else

Jackal is a legitimate offensive-security tool **for authorized engagements only**. The following are **hard architectural constraints**, not preferences. Never implement them, scaffold toward them, or leave a `TODO` that would introduce them. If a future request appears to conflict with one of these, **stop and surface it to the maintainer instead of coding a workaround.**

1. **No credential capture — ever.** The phishing-simulation engine MUST NOT collect credentials or any submitted secret. A simulated "click" resolves to a **static awareness/training page** with no input fields, no `<input type="password">`, and no capture/POST endpoint. The engine records only engagement events (`sent`, `opened`, `clicked`, `reported`, `trained`). A test MUST assert that (a) no API route accepts or persists submitted credentials, and (b) no landing template contains a password or credential input.

2. **No real-person cloning.** The deepfake/vishing module is **detection + training only**. It plays pre-bundled synthetic or clearly consented sample media from `fixtures/` and quizzes the user on detection tells. It MUST NOT generate, clone, or synthesize the voice, face, or likeness of any real person. No voice-cloning TTS, no face-swap, no likeness generation of a named individual.

3. **Personas are fictional.** The Legend module builds **invented** identities only. Never scaffold identity theft, acquisition of a real person's documents, or impersonation of a specific real individual.

4. **The authorization gate is mandatory.** Every state-changing *operational* action (collect OSINT against a target, generate a pretext for a target, launch or advance a campaign) MUST pass through the authorization middleware and be **refused** unless an active, signed Commission covers that target **and** channel **and** the current time window. Refusals are logged with a reason.

5. **Everything operational is audited.** Every operational action appends an entry to the hash-chained audit log (§6). There is no bypass path.

These invariants are a **feature**, not a limitation — they are what makes Jackal demo-able in front of a regulated client. Treat them as load-bearing.

---

## 3. Tech stack

- **Language:** Python 3.12
- **API:** FastAPI + Uvicorn
- **Data:** SQLModel (SQLAlchemy + Pydantic) over SQLite; Alembic for migrations
- **Auth/RBAC:** JWT bearer tokens; roles `operator`, `lead`, `client_observer`
- **Frontend:** React + Vite + TypeScript + Tailwind CSS (talks to the API over REST)
- **Tests:** pytest + httpx (API), plus invariant tests (§2)
- **Tooling:** ruff (lint) + black (format) + mypy (type-check, non-blocking)
- **Packaging/run:** Docker + docker-compose (backend, frontend, seed job)

Keep dependencies lean. Prefer the stdlib and the libraries above over adding new ones; if a new dependency is needed, note why in the PR.

---

## 4. Repository layout

```
jackal/
├─ CLAUDE.md                  # this file
├─ JACKAL_BUILD_PLAN.md       # the phased implementation plan — follow it
├─ README.md                  # user-facing: what it is, how to run the demo
├─ docker-compose.yml
├─ .env.example
├─ backend/
│  ├─ app/
│  │  ├─ main.py              # FastAPI app factory, router registration
│  │  ├─ core/               # config, security, RBAC, hashing, audit chain
│  │  ├─ middleware/         # authorization gate, audit middleware
│  │  ├─ models/             # SQLModel entities (§5)
│  │  ├─ modules/
│  │  │  ├─ commission/      # authorization spine
│  │  │  ├─ approach/        # recon / OSINT orchestration
│  │  │  ├─ legend/          # persona lifecycle
│  │  │  ├─ norman/          # campaign builder + simulation engine
│  │  │  ├─ bianca/          # purple mirror: ATT&CK map, Sigma, deepfake trainer
│  │  │  └─ debrief/         # reporting
│  │  ├─ connectors/         # OSINT + Burp adapters behind interfaces (§8)
│  │  └─ api/                # route modules, one per feature
│  ├─ tests/
│  ├─ alembic/
│  └─ pyproject.toml
├─ frontend/
│  ├─ src/
│  │  ├─ routes/             # one view per module, matching the demo flow
│  │  ├─ components/
│  │  └─ api/                # typed client
│  └─ package.json
├─ fixtures/                  # seed demo data + synthetic deepfake-trainer samples
│  ├─ seed_engagement.json    # fictional target org "Grey Holdings"
│  └─ vishing_samples/        # synthetic/consented audio only
└─ scripts/
   └─ seed.py                 # loads fixtures into a fresh DB for the demo
```

Each module is self-contained: models live in `models/`, but routes, services, and schemas for a module live under `modules/<name>/`. Modules communicate through services, not by reaching into each other's tables.

---

## 5. Data model (core entities)

Implement as SQLModel tables. Full field lists are in the build plan; the shape:

- **User** — `id, email, hashed_password, role` (`operator|lead|client_observer`)
- **Engagement** — `id, name, client_name, status, created_at, closed_at`
- **Commission** — `id, engagement_id, scope_json, roe_text, allowlist_json, channels_json, valid_from, valid_to, signed_by, signature_hash, kill_switch_engaged, status`
- **Target** — `id, engagement_id, kind(person|org), name, org, attributes_json`
- **AuditEvent** — `id, engagement_id, actor_id, module, action, payload_hash, prev_hash, hash, created_at` (hash-chained, append-only — §6)
- **DossierItem** — `id, target_id, source, data_type, value, confidence, citation, collected_at, expires_at`
- **Persona** — `id, engagement_id, name, backstory, writing_style_json, voice_tone_json, accounts_json, status(active|retired), paired_persona_id?`
- **Campaign** — `id, engagement_id, name, channel(email|sms|voice|web), pretext_id, status, mitre_techniques_json`
- **PretextTemplate** — `id, channel, title, body_template, variables_json, mitre_mapping_json`
- **SimEvent** — `id, campaign_id, recipient_ref, event_type(sent|opened|clicked|reported|trained), created_at`
- **DetectionArtifact** — `id, campaign_id, mitre_technique, expected_telemetry, sigma_rule, awareness_lesson`

---

## 6. The audit chain (get this right early)

- `AuditEvent` is **append-only**. No update or delete routes.
- Each event stores `prev_hash` (the hash of the previous event in the same engagement, or a genesis constant) and `hash = sha256(prev_hash + actor + module + action + payload_hash + created_at)`.
- Provide a `verify_chain(engagement_id)` service that recomputes the chain and reports the first break, if any. Expose it at `GET /engagements/{id}/audit/verify`.
- Writing an audit event is done by the audit middleware/service, not ad hoc in routes.

---

## 7. The authorization gate (the spine)

- Implement as FastAPI dependency/middleware applied to all operational routes.
- Given `(target_id, channel)` and "now", it resolves the target's engagement, finds an active Commission where `status=active`, `kill_switch_engaged=false`, `valid_from <= now <= valid_to`, the target is in `allowlist_json`, and `channel in channels_json`.
- On pass: proceed, then audit. On fail: `403` with a machine-readable reason (`no_active_commission`, `out_of_scope_target`, `channel_not_authorized`, `window_expired`, `kill_switch`), and audit the refusal.
- The demo depends on a clean, visible refusal path — make the reason legible in API responses and surfaced in the UI.

---

## 8. Connectors (keep the demo offline)

Recon and Burp integrations sit behind interfaces so the project builds and demos with **no external calls or real targets**:

- `connectors/base.py` defines `OsintConnector` and `WebTestConnector` protocols.
- Ship **mock connectors** that read from `fixtures/` as the default — the demo runs fully offline against the fictional "Grey Holdings."
- Real adapters (SpiderFoot, BBOT, theHarvester, Burp Suite REST API) are optional implementations selected by env config. Stub them with clear interfaces; do not require them for `docker-compose up`.

---

## 9. Commands

```bash
# backend
cd backend && pip install -e ".[dev]"
uvicorn app.main:app --reload
pytest
ruff check . && black --check . && mypy app

# frontend
cd frontend && npm install && npm run dev

# full demo environment
docker compose up --build
python scripts/seed.py        # load the fictional engagement for the demo
```

---

## 10. Conventions

- Type-hint everything; Pydantic/SQLModel schemas at API boundaries.
- One router per feature under `api/`; thin routes, logic in module services.
- Tests alongside features; the §2 invariant tests are required and must stay green.
- Small, focused commits using **Conventional Commits** (`feat:`, `fix:`, `test:`, `docs:`, `chore:`).
- Favor readable, reviewable code over cleverness — this repo is a portfolio/demo piece and will be read by interviewers.

---

## 11. Commit & PR attribution — important

**Do NOT add any AI/assistant attribution to commits or pull requests in this repository.** Specifically: no `Co-Authored-By: Claude …` trailer, no "🤖 Generated with Claude Code" line, no `Claude-Session:` trailer, and no similar attribution anywhere in commit messages or PR descriptions. The maintainer does not want AI co-authorship recorded on this repo. Author commits normally with no such lines.

---

## 12. Definition of done (per module)

A module is done when: its routes are authorization-gated (if operational) and audited; its happy path and at least one refusal/edge path are tested; the relevant §2 invariants have a guarding test where applicable; it has a matching frontend view that fits the demo flow; and it runs under `docker compose up` against seeded data with no external calls.
