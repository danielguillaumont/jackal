# Progress

## 2026-11-29 — Bootstrap
- Initial commit, `.gitignore`, `.gitattributes`; private GitHub repo created and `main` pushed.

## 2026-11-29 — M0 Scaffold
- Backend: FastAPI app factory, env-driven settings, SQLModel session, `/health`, Alembic wiring.
- Frontend: Vite + React + TS + Tailwind v4 shell; `/api` proxied to the backend.
- Docker: backend + nginx frontend + one-shot `seed` job; host ports configurable.
- Gates: ruff, black, mypy, pytest green; `docker compose up` serves API + UI.

## 2026-11-29 — M1 Commission + audit chain
- Models: User, Engagement, Commission, Target, AuditEvent (Alembic `0001`).
- Hash-chained, append-only audit log (`verify_chain`, ORM update/delete guards, no mutating routes).
- JWT login + RBAC (`operator`, `lead`, `client_observer`); lead-only sign / kill switch / revoke / close.
- Commissions are HMAC-signed over their authorizing content; tampering after signing deactivates them.
- Authorization gate with the five audited refusal reasons; `POST /gate/check` probe.
- Invariant harness: every route marked `x-jackal-operational` must have a refusal + audit case.
- Seed: fictional Grey Holdings engagement (5 in-scope targets, 1 excluded third party), signed commission.
- UI: login, demo-flow shell, Commission view (scope/RoE/allowlist, sign, kill switch, gate probe, audit + verify).
- Verified in `docker compose` via nginx: out-of-scope probe → 403 `out_of_scope_target`, chain valid.

## 2026-11-29 — M2 The Approach (recon / OSINT)
- `DossierItem` model (Alembic `0002`); `OsintConnector` / `WebTestConnector` protocols.
- Offline `MockOsintConnector` over `fixtures/osint/grey_holdings.json`; SpiderFoot/BBOT/theHarvester/Burp stubs.
- `POST /targets/{id}/collect` gated on the `osint` channel and audited; dedupes on re-collect.
- Every item carries source, confidence, citation and a retention `expires_at`; audited retention sweep purges.
- Explainable human-attack-surface score (5 weighted categories, 0–100).
- UI: target list with scores, collection, dossier table, retention clock, score breakdown.
- Verified in compose: CFO dossier builds offline (score 61); excluded third party → `out_of_scope_target`.

## 2026-11-29 — M3 The Legend (persona lifecycle)
- `Persona` model (Alembic `0003`): invented name, cover role/org, backstory, claimed facts, self-declared
  writing-style profile, voice/tone guide, controlled-accounts registry, `active|retired`, pairing.
- Closed input schema (`extra="forbid"`) plus a required fictional attestation: no real-identity import path.
- Rules-based consistency linter compares a draft to the persona's *own* declared profile (formality,
  greeting/sign-off, avoided phrases, spelling convention, emoji, sentence length, claimed org/location/role);
  `ConsistencyChecker` protocol is the seam for a later local checker.
- Good cop / bad cop pairing; retirement scrubs controlled-account handles and unpairs.
  `ensure_active_for_campaign` blocks retired personas (wired into Norman in M4).
- All persona actions audited. Seed adds a fictional persona; seed stages are now independently idempotent.
- Compose fix: the `seed` job reuses the backend image so it is rebuilt with it.
- UI: persona list, detail, invent form with attestation, live linter panel, pair/retire.
