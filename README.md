# Jackal

> An authorization-gated, purple-team-native social-engineering engagement platform
> (OSINT, persona lifecycle, phishing/vishing simulation, vishing-detection training), mapped to MITRE ATT&CK.

Jackal runs an **authorized** human-focused offensive engagement end to end:

**recon → legend → campaign → detection mirror → debrief**

with provable authorization (the *Commission*) at its spine and a tamper-evident, hash-chained audit log
recording every operational action. The red operator and the blue hunter ("Bianca") work in the same room.

![Bianca — the purple mirror](docs/screenshots/05-bianca.png)

## What Jackal will not do (by design)

These are hard architectural constraints, each guarded by a test:

| Constraint | Guarded by |
|---|---|
| **No credential or secret capture.** A simulated "click" lands on a static awareness page with no inputs and no capture endpoint; only `sent/opened/clicked/reported/trained` are recorded. The platform's own `POST /auth/login` is the single pinned exemption (Argon2id, never logged or audited). | `test_invariant_no_credential_capture.py` |
| **No cloning of real people.** The vishing/deepfake trainer is detection + training only, on fictional annotated transcripts. No voice, face or likeness is generated; no media routes or uploads exist. | `test_invariant_no_media_generation.py` |
| **Personas are fictional.** No import path for real identities or documents; every persona carries a fictional attestation. | `test_invariant_no_real_identity.py` |
| **Nothing operational runs without a signed Commission** covering the target, channel and time window. Refusals are explicit (`out_of_scope_target`, `channel_not_authorized`, `window_expired`, `kill_switch`, `no_active_commission`) and audited. | `test_gate.py`, `test_invariants.py` (every route marked operational is exercised in- and out-of-scope) |
| **Everything operational is audited** in an append-only SHA-256 chain with `GET /engagements/{id}/audit/verify`. | `test_audit_chain.py` |

Also out of scope: live exploitation payloads, C2, MFA-bypass proxying, and any real target. The demo runs
**fully offline** against the fictional "Grey Holdings plc" (reserved `.example` domains).

## Quick start

```bash
make demo                                   # or: docker compose --profile demo up --build -d
# open http://localhost:8080 and sign in as lead@jackal.local / jackal-demo
```

`make demo` builds the images, starts the API and UI, migrates the database, and seeds the fictional
engagement (idempotent). If port 8080 is taken: `JACKAL_UI_PORT=8088 make demo`.

| Login | Role | Can |
|---|---|---|
| `lead@jackal.local` | lead | everything, incl. signing commissions and the kill switch |
| `operator@jackal.local` | operator | run the engagement inside the commission |
| `observer@jackal.local` | client_observer | read-only view, reports, the trainer |

All demo passwords are `jackal-demo`. Other targets: `make seed`, `make down`, `make reset` (drops the demo
volume), `make test`, `make lint`.

### Local development

```bash
cd backend && python -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
alembic upgrade head && python ../scripts/seed.py
uvicorn app.main:app --reload
pytest && ruff check . && black --check . && mypy app

cd frontend && npm install && npm run dev   # http://localhost:5173, proxies /api to :8000
```

## The 6-minute demo

The navigation is the demo: six steps down the left rail, then the close.

| # | Step | Show | Say |
|---|---|---|---|
| 1 | **Commission** | The signed commission (HMAC signature, window, allowlist with Edmund Pryce struck through), the RoE, the kill switch, the audit chain → **Verify chain**. | "Nothing runs without this. Every action below lands in a hash chain the client can verify." |
| 2 | **The Approach** | Pick *Marguerite Vasseur* → **Run collection**. The dossier fills with sourced, confidence-scored, expiring items and an exposure score. | "Passive, gated on the `osint` channel, offline connector, and it expires on a retention clock." |
| 3 | **The Legend** | Persona *Hugo Marchetti*. In the linter type something off-voice, e.g. `Hey Callum!! wire the funds now 😀`. | "The linter checks drafts against the persona's own declared voice — the slip is caught before it burns the legend." |
| 4 | **Norman** | Assemble an email sim from the supplier-onboarding pretext, preview it, **Launch simulation**; open the training link — a static page, no inputs. Step the branching vishing practice script. | "Launch is gated per recipient. The 'landing page' is pure training — there is nothing to capture." |
| 5 | **Bianca** | Coverage heatmap; the seeded campaign's red action beside its telemetry, Sigma rule and awareness lesson; take the *'CFO' urgent payment* trainer call and score it. | "Every red action has a blue mirror. The trainer is transcripts only — no voice is ever synthesized." |
| 6 | **The Debrief** | **Generate debrief** → findings, prioritized remediation, metrics (click vs report rate, time to first report), heatmap → **Download PDF**. | "One click to a client report. Its SHA-256 is in the audit chain, so the delivered copy is verifiable." |
| 7 | **The close** | Back on Commission: **Gate probe** → Edmund Pryce / email → refused (`out_of_scope_target`), logged as an audit event. Optionally engage the kill switch and retry a launch. | "That's the whole point." |

<details>
<summary>Screenshots of every step</summary>

| | |
|---|---|
| ![Commission](docs/screenshots/01-commission.png) | ![Approach](docs/screenshots/02-approach.png) |
| ![Legend linter](docs/screenshots/03-legend-linter.png) | ![Norman](docs/screenshots/04-norman.png) |
| ![Bianca](docs/screenshots/05-bianca.png) | ![Debrief](docs/screenshots/06-debrief.png) |
| ![Refusal](docs/screenshots/07-refusal.png) | |

</details>

## Architecture

```
frontend (React + Vite + Tailwind)  ──/api──▶  backend (FastAPI)
                                               ├─ middleware/gate.py      authorization gate (the spine)
                                               ├─ core/audit.py           hash-chained, append-only audit log
                                               ├─ modules/commission      engagements, targets, signed commissions, kill switch
                                               ├─ modules/approach        gated OSINT → cited, expiring dossier + exposure score
                                               ├─ modules/legend          fictional personas, style linter, pairing, retirement
                                               ├─ modules/norman          campaign builder, benign simulation, vishing practice
                                               ├─ modules/bianca          detection artifacts, Sigma, ATT&CK coverage, trainer
                                               ├─ modules/debrief         report builder, Markdown + PDF export
                                               └─ connectors/             OSINT / web-test protocols; mock (offline) by default
SQLite (SQLModel + Alembic) · fixtures/ (fictional engagement, detection catalog, trainer transcripts)
```

Detection content (`fixtures/detection_catalog.json`) and trainer transcripts
(`fixtures/vishing_samples/transcripts.json`) are maintained as fixtures; the code loads, validates and
renders them (Sigma rule objects → validated YAML) rather than authoring them.

## Status

All milestones M0–M7 are complete — see [`PROGRESS.md`](PROGRESS.md), the plan in
[`JACKAL_BUILD_PLAN.md`](JACKAL_BUILD_PLAN.md), and deferred items in [`BLOCKERS.md`](BLOCKERS.md).
