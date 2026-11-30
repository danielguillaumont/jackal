# Jackal

> An authorization-gated, purple-team-native social-engineering engagement platform
> (OSINT, persona lifecycle, phishing/vishing simulation, emulated identity attack chains, vishing-detection
> training), mapped to MITRE ATT&CK.

Jackal runs an **authorized** human-focused offensive engagement end to end:

**recon → legend → campaign → identity kill chain (emulated) → detection mirror → debrief**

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
| **No live token theft, no real tenant.** Every AiTM / token-replay / device-code / consent stage is emulated: no proxy, no relayed auth, no real device code or consent, no token or cookie captured, no Graph / Entra / IdP call. A stage only appends synthetic events from a fixture to a local log store. | `test_invariant_no_live_identity_attack.py` (import + string scan of M8 code, network sockets blocked while every chain runs, only the local tables change) |

Also out of scope: live exploitation payloads, C2, live MFA-bypass proxying, and any real target or tenant. The demo runs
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

## The 7-minute demo

The navigation is the demo: seven steps down the left rail, then the close (about seven minutes with the
kill-chain beat).

| # | Step | Show | Say |
|---|---|---|---|
| 1 | **Commission** | The signed commission (HMAC signature, window, allowlist with Edmund Pryce struck through), the RoE, the kill switch, the audit chain → **Verify chain**. | "Nothing runs without this. Every action below lands in a hash chain the client can verify." |
| 2 | **The Approach** | Pick *Marguerite Vasseur* → **Run collection**. The dossier fills with sourced, confidence-scored, expiring items and an exposure score. | "Passive, gated on the `osint` channel, offline connector, and it expires on a retention clock." |
| 3 | **The Legend** | Persona *Hugo Marchetti*. In the linter type something off-voice, e.g. `Hey Callum!! wire the funds now 😀`. | "The linter checks drafts against the persona's own declared voice — the slip is caught before it burns the legend." |
| 4 | **Norman** | Assemble an email sim from the supplier-onboarding pretext, preview it, **Launch simulation**; open the training link — a static page, no inputs. Step the branching vishing practice script. | "Launch is gated per recipient. The 'landing page' is pure training — there is nothing to capture." |
| 5 | **Kill Chain** | *AiTM Session Theft*, target *Marguerite Vasseur* → **Run chain (emulated)**. Stages light up left to right: recon and the spearphish are benign steps, then AiTM relay → session-cookie replay → cloud-account use → mailbox collection, each **caught**. Open a fired card: Entra ID Protection risk names (`attackerinTheMiddle`, `anomalousToken`…) and the production KQL. Scroll to the log store: the synthetic events each detection fired on. Try *Edmund Pryce* → refused. | "This is how cloud intrusions actually happen now — token theft after MFA, not password guessing. Jackal emulates it end to end without touching a tenant: no proxy, no token, just synthetic sign-in logs, and every stage has a detection that fires." |
| 6 | **Bianca** | Coverage heatmap — now including the identity techniques (◆ = emulated stage); the seeded campaign's red action beside its telemetry, Sigma rule and awareness lesson; take the *'CFO' urgent payment* trainer call and score it. | "Every red action has a blue mirror. The trainer is transcripts only — no voice is ever synthesized." |
| 7 | **The Debrief** | **Generate debrief** → findings (incl. "emulated identity attacks were detected"), prioritized remediation, metrics, heatmap, chain outcomes. Toggle **Technical / Executive / Legal**; on *Legal* point at the commission signature and the audit-chain head hash → **Download PDF**. | "One snapshot, three audiences. Each variant's SHA-256 is in the audit chain; the legal one cites the commission and the chain head, so the client's counsel can verify exactly what was authorized and done." |
| 8 | **The close** | Back on Commission: **Gate probe** → Edmund Pryce / email → refused (`out_of_scope_target`), logged as an audit event. Optionally engage the kill switch and retry a launch. | "That's the whole point." |

<details>
<summary>Screenshots of every step</summary>

| | |
|---|---|
| ![Commission](docs/screenshots/01-commission.png) | ![Approach](docs/screenshots/02-approach.png) |
| ![Legend linter](docs/screenshots/03-legend-linter.png) | ![Norman](docs/screenshots/04-norman.png) |
| ![Bianca](docs/screenshots/05-bianca.png) | ![Debrief](docs/screenshots/06-debrief.png) |
| ![Kill chain](docs/screenshots/08-killchain.png) | ![Legal debrief](docs/screenshots/09-debrief-legal.png) |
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
                                               ├─ modules/killchain       emulated identity attack chains → local synthetic log store
                                               ├─ modules/bianca          detection artifacts, Sigma, ATT&CK coverage, trainer,
                                               │                          identity detections + local evaluator
                                               ├─ modules/debrief         report builder, technical/executive/legal, Markdown + PDF
                                               └─ connectors/             OSINT / web-test protocols; mock (offline) by default
SQLite (SQLModel + Alembic) · fixtures/ (fictional engagement, detection catalog, trainer transcripts,
                                         attack chains, identity detections, synthetic sign-in events)
```

Detection content (`fixtures/detection_catalog.json`) and trainer transcripts
(`fixtures/vishing_samples/transcripts.json`) are maintained as fixtures; the code loads, validates and
renders them (Sigma rule objects → validated YAML) rather than authoring them. The same holds for M8's
`attack_chains.json`, `identity_detections.json` and `synthetic_signin_events.json`: each detection's KQL
is shown as the production query, and a small local evaluator reproduces its intent over the synthetic
events so the demo fires offline (tests assert positives fire and negatives don't; Sigma rules are
cross-checked by a generic selection matcher).

## Where Jackal fits

Jackal does not compete with CALDERA or Atomic Red Team on host-level TTP execution, and it is not a
delivery-only phishing tool. It owns the **human + identity** attack-emulation lane — governed by the
authorization spine, mirrored by detection, fully offline and auditable — and is meant to interoperate
with that ecosystem (ATT&CK Navigator layer export is next on the roadmap) rather than replace it.

**Roadmap:** ATT&CK Navigator JSON export of exercised techniques · optional local-LLM assist for pretext
and report drafting (gated, audited, simulation copy only) · an AI red-teaming module (MITRE ATLAS,
prompt injection of AI agents), tracked separately.

## Status

All milestones M0–M8 are complete — see [`PROGRESS.md`](PROGRESS.md), the plan in
[`JACKAL_BUILD_PLAN.md`](JACKAL_BUILD_PLAN.md), and deferred items in [`BLOCKERS.md`](BLOCKERS.md).
