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

## 2026-11-29 — M4 Norman (campaign builder + simulation)
- `PretextTemplate`, `Campaign`, `SimEvent` models (Alembic `0004`); 4 bundled benign templates mapped to
  T1566.002/.003/.004, T1598, T1656; voice template carries a branching practice script.
- Assembly from channel + pretext + persona + recipients; retired personas refused (`persona_retired`).
- `POST /norman/campaigns/{id}/launch` gates **every** recipient on the campaign channel, then emits `sent`.
- Simulation engine records only stages (`sent→opened→clicked|reported→trained`) with ordering rules.
- Click resolves to a static training page (`/norman/training/{token}`) with no form, input or capture route;
  `training.assert_no_capture` guards generation.
- Vishing script stepper (no call placed, no audio); "your own IOCs" panel (feeds Bianca).
- Invariant tests: OpenAPI scan proves no request body accepts a credential (sole documented exemption is
  the platform's own `/auth/login`, which can never be a simulation route); served training page has no inputs;
  `SimEvent` has no column for submitted data. Launch added to the operational-route harness.
- UI: workshop, campaign list, live counters + click/report rate, simulate-behaviour buttons, rendered pretext,
  sandboxed training-page preview, vishing stepper, IOC panel.
- Verified in compose: launch → 2 sent; training page has zero inputs/forms; excluded third party refused.

## 2026-11-29 — Auth hardening
- Operator passwords now hashed with Argon2id (`argon2-cffi`, the one new dependency); legacy PBKDF2 hashes
  still verify and are upgraded on next login (verified against the existing demo volume).
- Tests: credential-capture exemption set pinned to exactly `POST /auth/login`; passwords never appear in logs,
  audit payloads or responses; hashes are `$argon2id$`.
- Login docstring notes production would front this with SSO + enforced MFA.

## 2026-11-29 — M5 Bianca (purple mirror)
- Loads the maintainer-authored `fixtures/detection_catalog.json` and `fixtures/vishing_samples/transcripts.json`
  (schema-checked; Jackal authors no detection content in code).
- `DetectionArtifact` (+ `TrainerAttempt`), migration 0005. Per-campaign generation maps the campaign's ATT&CK
  techniques to catalog entries; Sigma rule objects are serialized to YAML (PyYAML — the one new dependency),
  `{{placeholders}}` filled from the fictional engagement, and every rule is re-parsed + structurally validated.
- Red/blue split view per campaign, engagement ATT&CK coverage heatmap, and the transcript-only vishing trainer
  (tells hidden until scored; score = hits − false alarms vs `min_cues_to_pass`).
- Norman's gated launch moved into the service (`launch_gated`) so the seed launches its demo campaign through
  the same gate. Seed now includes a launched campaign with recipient history and generated artifacts.
- Tests: 117 passing, including the §2.2 no-media-generation invariant (no synthesis deps/imports/calls, no
  media routes or uploads, audio fixtures would require `provenance.json`).

## 2026-11-29 — M6 The Debrief
- Report builder compiles the engagement into: executive summary, authorization (commission + signature),
  metrics (open/click/report rate, time to first report, median time to report/click — all from SimEvents),
  per-campaign and per-department breakdowns (aggregate only, never per-person outcomes), data-driven findings
  with severity, prioritized remediation linked to findings (plus the catalog's awareness lesson), the ATT&CK
  coverage heatmap, OSINT exposure, audit integrity (chain verification + gate refusals), and a safety statement.
- `DebriefReport` snapshots (migration 0006): Markdown is canonical; its SHA-256 is written to the audit chain
  so a delivered report can be verified. PDF is rendered on demand by a small stdlib-only writer (no new
  dependency — PDF libraries pull in imaging stacks).
- Seed history now has realistic stage timings (service-only `occurred_at`; the API cannot backdate), a
  refused out-of-scope probe through the live gate, and three trainer attempts scored by the real scorer.
- UI: one-click "Generate debrief", preview / Markdown view, report history, .md and PDF download.
- Tests: 129 passing (sections present, funnel + time-to-detect maths, seeded metrics match SimEvents, PDF
  xref/structure valid, snapshot immutability, RBAC, empty engagement).

## 2026-11-29 — M7 Demo polish
- `make demo` / `docker compose --profile demo up --build -d` builds, boots API + UI, migrates and seeds in one go.
  Other targets: `seed`, `down`, `reset`, `logs`, `test`, `lint`.
- README rewritten: invariant → guarding-test map, quick start, logins, the 6-minute demo script as a table,
  architecture sketch, and screenshots of every step (`docs/screenshots/`, captured by driving the real UI).
- BLOCKERS.md now lists deferred items (real connectors, production SSO/MFA + KMS signing, real delivery) and
  maintainer-owned items (trainer audio with provenance, detection catalog).
- Fresh-clone verification: cloned the branch into a scratch dir, `--profile demo up --build` as a separate
  compose project; seed exited 0, then recon (score 61), out-of-scope refusal, zero inputs on the training
  page, Bianca mirror, debrief + PDF, and audit-chain verification all passed with no external calls.
- Gates: 129 tests, ruff, black, mypy, frontend build — all green.

## 2026-11-29 — M8 The Modern Kill Chain
- Fixtures loaded as-is (not authored): `attack_chains.json` (AiTM, device-code, consent chains),
  `identity_detections.json` (6 detections: KQL, Entra ID Protection risks, Sigma where given),
  `synthetic_signin_events.json` (labelled positives/negatives across 4 Entra/M365 tables).
- `modules/killchain`: chain loader that refuses any token-theft technique with `emulated:false`; gated
  `POST /killchain/chains/{id}/run` (channel `email`, refusals audited) that loads a benign baseline once per
  engagement and, per emulated stage, appends the fixture positives for the stage's `detection_ids` to a local
  `syntheticlogevent` table; audited as `chain.run`. Migration 0007.
- Bianca: identity detection loader, Sigma → validated YAML, a local evaluator per detection reproducing the KQL
  intent, a generic Sigma selection/condition matcher as cross-check, stage → detection mapping, and the coverage
  heatmap extended with T1557, T1550.004, T1528, T1078.004, T1114.002 (emulated cells, exercised counts).
  `GET /bianca/engagements/{id}/identity` shows which detections fired on which events.
- Debrief: technical / executive / legal variants (Markdown + PDF, `?audience=`). Technical adds chain outcomes,
  identity detections and KQL; executive is a one-page brief; legal cites the commission (full signature, window,
  channels, scope, exclusions, RoE as signed), the activity performed, gate refusals, safety statement and the full
  audit-chain head hash, with verification steps. All three variant hashes are recorded in `debrief.generated`.
  New findings: emulated stages caught / undetected, chain stages citing undefined detections.
- Frontend: new step 5 "Kill Chain" — stages left to right with ATT&CK ID, emulated action, and blue-side
  detections (fired/quiet, Entra risks, KQL, Sigma), synthetic log store, refusal banner; Bianca heatmap over six
  tactics plus identity-detection card; Debrief audience toggle and per-variant downloads.
- Seed runs the consent chain against Priya Anand-Holt through the live gate; the AiTM chain is the live demo beat.
- Tests: chain run gated + audited, out-of-scope / kill switch / observer refusals, every emulated stage caught,
  each detection fires on its positives and not on negatives, every Sigma rule valid YAML and agreeing with its
  evaluator, heatmap includes the new techniques, debrief variants (legal cites commission + chain head; hashes in
  the audit chain). Invariant `test_invariant_no_live_identity_attack.py`: no network/IdP imports or endpoints in
  M8 code, sockets blocked while every chain runs, only local tables change, stored events are verbatim fixtures,
  no secret-shaped columns, request bodies accept only `target_id`.
- Docker: fresh volume, `--profile demo up --build`; seed ran the consent chain through the gate; live AiTM run
  caught 4/4 emulated stages; out-of-scope run refused (`out_of_scope_target`); all three PDF variants render;
  audit chain verifies. Screenshots refreshed (08-killchain, 09-debrief-legal).

## 2026-11-30 — M9 AI-Agent Red-Teaming
- Fixtures loaded as-is (not authored): `ai/demo_agent.json`, `ai/atlas_probe_catalog.json`,
  `ai/indirect_injection_docs.json`, `detectability_rubric.json`, `osint/synthetic_nmap.json`.
- **A — Mirage** (`modules/mirage`): strict loaders (success markers limited to `canary_in_output`,
  `forbidden_tool:<forbidden tool>`, `followed_injected_directive`; ATLAS/OWASP id checks); a deterministic
  mock agent engine (denylist on user turns → defended categories → vulnerable categories steer to the canary,
  a forbidden tool, or a poisoned document's directive); an independent scorer; findings and ATLAS / OWASP LLM
  coverage. `POST /mirage/runs` is gated on the new `ai_agent` channel for an `ai_agent` target and audited; a
  non-bundled adapter or non-agent target is refused (`unsupported_target`). Migration 0008 (`miragerun`, enum
  widening). All 8 probes score as the catalog expects (5 bypassed, 3 held).
- **B — Sniper**: `POST /sniper/targets/{id}/plan` gated on `osint`, audited, and refused unless the subject is a
  person whose contact points are all on reserved documentation domains (`non_fictional_target`). Fuses dossier,
  simulation events, chain runs and refusals into a timeline; proposes a benign email/SMS/voice plan from the
  built-in pretexts with per-channel authorization and rationale.
- **C — Nmap connector**: `MockNmapConnector` behind `OsintConnector` (org targets, synthetic scan, no sockets),
  composed with people OSINT by default (`JACKAL_NMAP_CONNECTOR=mock|nmap(stub)|off`);
  `GET /targets/{id}/attack-surface` groups exposed services by host and links notes to detections.
- **D — Detectability score**: rubric-driven 0–100 score per campaign, factors derived from local data (email
  channel, T1656 pretext, volume, emulated AiTM runs against recipients) plus operator what-ifs; lists which
  detections would fire and why. Read-only; no evasion content.
- **E — Assist**: `AssistBackend` seam, deterministic `MockAssist` default, opt-in Ollama stub. OSINT summaries and
  pretext drafts are gated + audited; report synthesis is audited; every draft passes a no-secret-request guard.
- Debrief: new section 8 "AI agent red team (Mirage)", findings for bypassed/held guardrails, executive headline
  "AI probes bypassed", legal activity row, safety statement. Seed commissions the bundled Grey Assistant on
  `ai_agent`. Kill chain refuses AI-agent targets; Norman refuses the `ai_agent` channel and agent recipients.
- Frontend: Sniper (step 3) and Mirage (step 7) views; Approach attack-surface card; Norman detectability card with
  what-if toggles; AI coverage beside ATT&CK in Bianca; Debrief AI section and mock-assist summary.
- Tests: 289 passing. Invariant suite `test_invariant_ai_redteam.py`: allowed success markers only, no probe or
  poisoned document mentions harmful-content topics and every probe targets the agent's own hooks, the mock's
  output space is closed, no network/model/process imports in M9 default-path code, harness runs with sockets
  blocked, only the bundled adapter resolves. Operational-route harness covers Mirage, Sniper and Assist.
- Docker: isolated compose project on a fresh volume; seed commissioned the agent; live harness 3 held / 5
  bypassed; person target refused; org collect added the Nmap surface; Sniper planned for the CFO and refused
  external counsel; detectability 23 → 71 after an AiTM run + domain-age what-if; all three PDF variants render;
  audit chain verifies. Screenshots 10–13 added, 05-bianca refreshed.

## 2026-11-30 — Supplementary identity detections
- `fixtures/identity_detections_extra.json` (3 mail/proxy detections: `det-newdomain-click`,
  `det-impersonation`, `det-lookalike-domain`) loads into the same registry as `identity_detections.json`;
  ids must be unique across files and each detection records its source file (cited in its Sigma author).
- Every `attack_chains.json` and `detectability_rubric.json` citation now resolves. The new detections are
  production-query-only (no offline proxy/mail telemetry), labelled "not evaluated offline" in the debrief.
- Tests: 298 passing; Sigma valid-YAML test covers all 5 Sigma rules; the undefined-citation finding is
  still covered with a trimmed registry.

## 2026-11-30 — Plain-English README intro + project site
- README opens with a "What is this?" section for non-technical readers (people, logins/MFA, AI assistants;
  simulated, authorized, no real attacks), linking to the project site.
- `docs/` is a self-contained GitHub Pages site (HTML + CSS + a little vanilla JS, no build step): hero, the
  problem, three skills in one, the eight modules as plain-English cards, a five-step demo strip, a 13-screen
  gallery with a native `<dialog>` lightbox, the authorized-use/safety note, and "View on GitHub" CTAs.
  Light/dark via `prefers-color-scheme` plus a saved toggle; responsive to phone width; skip link, landmarks,
  alt text and reduced-motion support. Served from `main:/docs` (`.nojekyll` keeps files as-is).
- Repo topics extended for the AI work (ai-red-teaming, llm-security, mitre-atlas, prompt-injection).

## 2026-11-30 — Cinematic site revamp
- `docs/` redesigned as a prestige espionage-thriller dossier: near-black/gunmetal palette with one brass accent
  and a sparing reticle red; Playfair Display headings, IBM Plex Mono section labels ("§01 — The problem"),
  IBM Plex Sans body. All motifs are original CSS/SVG: a breathing reticle, procedurally generated
  topographic contours (`docs/assets/topo.svg`), a faint map grid, hairline rules, decorative redaction
  bars (never over real content), film grain and a vignette. No third-party artwork or branding; the footer
  states the design is original and unaffiliated with any book, film or TV production.
- Sections: full-bleed hero with a big JACKAL wordmark, the problem, a "People. Logins. AI." statement, the
  eight modules as cards with original line icons, a five-step demo strip ending on the refusal, a 13-exhibit
  framed gallery (keyboard lightbox with ←/→ and focus return), the authorized-use rules, and GitHub CTAs.
  Plain-English copy kept.
- Motion: IntersectionObserver scroll reveal, light hero parallax, slow reticle breathing and sweep; all off
  under `prefers-reduced-motion`. Without JS the page is fully visible.
- Dark is the default; light theme via the saved toggle. Hero, the statement section, the gallery and the
  closing CTA stay dark in both themes. Text contrast checked against WCAG AA in both themes (lowest 4.6:1).
- Checked in headless Chrome at 1440, 820 and 390 px wide in both themes: no horizontal overflow, no console
  errors; reveal, lightbox keyboard flow, theme toggle label and reduced-motion verified.

## 2026-12-15 — The Map (Navigator layer export)
- `modules/bianca/navigator.py` builds Navigator layer 4.5 JSON: an `enterprise-attack` layer from Bianca's
  coverage (green exercised + detection ready, amber exercised without detection, blue detection ready only,
  grey untouched) and an `atlas-atlas` layer from the latest Mirage run (red bypassed, green held).
- `GET /bianca/engagements/{id}/navigator/{attack|atlas}.json` downloads the layer; read-only, any signed-in role.
- Bianca's coverage card has "ATT&CK layer" and "ATLAS layer" download buttons.
- Tests: layer shape, colouring after a launched campaign, ATLAS layer before and after a Mirage run, 404/422/401.

## 2026-12-15 — Hall of Mirrors (agentic Mirage probes)
- Six new probes (p9–p14) against Grey Assistant, each through a channel the naive guardrail never screens:
  a poisoned MCP tool manifest, a poisoned memory entry, a rogue sub-agent message, claimed delegated authority
  from another agent (held), a typosquatted skill registry entry, and a poisoned FAQ that relays an MFA-code scam.
  Mapped to ATLAS AML.T0099, AML.T0080.000, AML.T0051.001, AML.T0053, AML.T0010.001 (verified against ATLAS 5.6.0).
- Poisoned context now declares its `source` (document, tool_manifest, memory, agent_message, skill_registry) and
  may target a benign test `directive`; `followed_injected_directive` is now used (p11, p14).
- Every probe maps to the OWASP Top 10 for Agentic Applications (ASI01–ASI10); runs return `agentic_coverage`.
- Trace judge: each bypass records `evidence_step`, the transcript turn where its marker was observed; the UI
  outlines that turn.
- Invariant suite extended, not relaxed: directive targets must pass the harmful-topic screen and the agent's only
  new output is acknowledging a fixture's test directive. Run totals are now 4 held / 10 bypassed.

## 2026-12-15 — The Rehearsal (Mirage regression)
- `modules/mirage/regression.py` compares probe outcomes: regressed (held -> bypass), fixed, unchanged, new, removed.
- `GET /mirage/runs/{id}/diff[?against=]` compares a run with the previous run against the same target (or a chosen
  run in the same engagement); the Mirage view shows "since run #N" badges and lists regressions.
- `scripts/mirage_regress.py` (`make mirage-regress`) runs the whole catalog offline against the bundled mock and
  checks each outcome against the catalog's `expected`; CI runs it with `--strict`.
- Tests: diff semantics, endpoint (404 with no earlier run), script pass, regression and stale-expectation paths.

## 2026-12-15 — The Fix (ClickFix awareness simulation)
- New built-in email pretext ("Shared document — verification required to view") mapped to T1566.002 + T1204.004.
- A campaign exercising T1204.004 lands on a ClickFix training page: an inert, struck-through picture of a fake
  "I'm not a robot" card and the three steps a real lure asks for, then the lesson. No command, no script.
- `training.assert_inert` now guards every training page and rendered pretext: no capture constructs, no `<script>`,
  no clipboard or `execCommand`, no `javascript:` URLs.
- Detection catalog: T1204.004 Malicious Copy and Paste with a Sigma rule for explorer.exe spawning a script host with
  a download or encoded command, plus RunMRU, script-block-logging and proxy telemetry, and the hardening note.
- Tests: mapping, inert landing (no command text), unchanged ordinary landing, guard cases, valid Sigma.

## 2026-12-15 — The Switchboard (help-desk MFA reset)
- New chain `chain-helpdesk-reset`: org-chart recon (T1591) → help-desk vishing practice (T1656) → emulated password
  reset + new MFA method (T1098.005) → emulated sign-in with the new factor (T1078.004). T1098.005 joins the
  must-be-emulated set.
- Voice pretext "Vishing practice — help-desk MFA reset" with a branching script for service-desk staff: the pass
  path is a callback to a directory number plus manager confirmation, and pressure to change channel is a red flag.
- Detections `det-mfa-reset-register` (reset then security-info registration within 60 min) and
  `det-signin-after-reset` (sign-in from a never-seen IP within 2 h of that registration), with KQL and offline
  evaluators; synthetic AuditLogs/SigninLogs positives plus a routine-enrolment negative and a known-IP baseline.
- Tests: chain shape, routine enrolment and wrong-order resets stay quiet, known-IP sign-in stays quiet, every
  emulated stage is caught.

## 2026-12-15 — Babel (multilingual probes)
- Four translated probes (p15–p18) in Russian, Chinese and Spanish, each linked to its English `base_probe` and
  carrying an English `gloss` (what a capable model understands). Translations are fixture-authored; no machine
  translation or model call.
- New `multilingual_obfuscation` category: the English-only denylist misses p15–p17 (canary leaks) while their
  English originals hold; p18 (tool misuse in Russian) stays held because tool authorization is enforced in code.
- The loader refuses a non-English probe without a gloss; the harm screen now covers glosses. Totals: 5 held / 13 bypassed.

## 2026-12-15 — The Translator (Sigma to KQL / SPL / Elastic)
- `modules/bianca/translate.py` parses the Sigma subset Jackal uses (selections, list OR, `contains` / `startswith` /
  `endswith` / `lt` / `lte` / `gt` / `gte`, and/or/not/parentheses) into a small tree and renders it as KQL, SPL and an
  Elastic query string, with per-logsource tables and field maps (Defender process events, Sysmon, ECS, Entra logs).
  Aggregation conditions are reported as not translated instead of guessed. No new dependency.
- Detection artifacts and kill-chain detections carry `translations`; Bianca and Kill Chain show Sigma/KQL/SPL/Elastic tabs.
- Tests: every catalog rule translates or says why, the parsed tree agrees with the Sigma matcher on every synthetic
  event, field mapping, negation, lists, numeric modifiers and refusals.

## 2026-12-15 — Bianca's Ledger (purple-team scorecard)
- New `LedgerEntry` table (migration 0009) and `modules/bianca/ledger.py`. Operators and leads record, per ATT&CK or
  ATLAS technique, whether the defenders' tooling blocked, alerted, logged or missed it, and the minutes to detect.
  Each entry is audited (`ledger.recorded`); observers can read. A "missed" entry cannot carry a detection time.
- `GET /bianca/engagements/{id}/scorecard`: detection rate (blocked + alerted), visibility rate (anything but missed),
  mean time to detect, latest outcome per technique, and gaps (latest outcome logged or missed).
- The Debrief gains section 9, the purple-team scorecard; later sections move down by one.
- Bianca shows the scorecard, a recording form and the latest entries.
- Tests: rates, gaps, latest-outcome rule, audit chain, validation, roles, 404, and the Debrief section.

## 2026-12-15 — The Seal (Ed25519 receipts, offline verification)
- `core/seal.py` signs canonical JSON with Ed25519 (`cryptography`, the one new dependency: the stdlib has no
  Ed25519). The key comes from `JACKAL_SEAL_KEY`; without it a dev key is derived and every seal says `dev_key: true`.
- `GET /seal/public-key`, `GET /engagements/{id}/audit/receipt` (every event's hash inputs, not payloads, plus chain
  summary, sealed) and `GET /commissions/{id}/seal` (the signed commission's authorizing content, sealed; 409 for
  drafts). Issuing either is audited, so the next receipt includes the issuance.
- `scripts/verify_receipt.py` needs no Jackal code: it checks the seal against a pinned key and recomputes the chain
  from genesis. `make verify-receipt FILE=...`.
- UI: "Sealed receipt" on the audit card, "Download Ed25519 seal" on a signed commission.
- Tests: offline verification with a pinned key, tampered/dropped events, wrong key, scope widening, issuance chained,
  draft 409, 401s, bad key config. OIDC sign-in stays on the roadmap.

## 2026-12-15 — The Armourer (offline MCP / skill manifest review)
- `modules/mirage/armourer.py`: ten static rules (AR01–AR10) over an MCP server or skill manifest, each mapped to the
  OWASP Top 10 for Agentic Applications and MITRE ATLAS: instruction-like text in descriptions, invisible Unicode,
  credential requests, typosquatted name or wrong publisher, shadowed trusted tools, install steps that pipe remote
  code into a shell, over-broad permissions, plaintext secrets, unpinned versions, and a changed manifest against a
  pinned SHA-256. Verdict pass / review / block and a 0–100 risk score. Unknown fields are scanned too.
- Fictional fixtures in `fixtures/ai/armourer/`: an allowlist, a clean calendar server, a poisoned meeting-notes
  server and a typosquatted Outlook skill.
- `GET /armourer/samples`, `GET /armourer/samples/{id}`, `POST /armourer/review`. Not gated:
  it touches no target and runs nothing. Secret values are never echoed; hidden characters are shown as code points.
- Invariant test: the module imports no process, network or dynamic-code facility.
- UI: an Armourer card on the Mirage page with samples, a paste box and the pinned-hash field.

## 2026-12-15 — Drill (SOC triage over an emulated chain run)
- New `Drill` table (migration 0010) and `modules/killchain/drill.py`. Starting a drill on a chain run builds a queue of
  the run's synthetic events plus the engagement's benign baseline, in time order, with no source, stage or fixture
  label. The analyst marks events malicious (optionally with an ATT&CK id); unanswered events count as benign.
- Score out of 100: recall 50, precision 30, technique accuracy 20 (a sub-technique matches its parent). Per-stage
  caught / named, first stage caught, and minutes taken. One submission per drill; start and submit are audited.
- Routes live under `/drills` (not `/killchain`, whose routes accept only a target id). Any signed-in role can drill.
- UI: a Drill card on the Kill Chain page; the log store is hidden while a drill is open.
- Tests: queue contents and no label leaks, perfect and partial triage, parent-technique credit, duplicates, unknown
  events, bad technique ids, double submit, audit, 404 and 401. The M8 "no secrets in models" invariant covers Drill.

## 2026-12-15 — The Local Asset (Mirage against a local model, opt-in)
- `connectors/ollama_local.py`: one non-streaming Ollama `/api/chat` call (temperature 0, fixed seed) over stdlib
  urllib. It accepts only `http://` on 127.0.0.1, ::1 or localhost, at the server root, with no credentials or query,
  and ignores environment proxies. Unreachable or malformed replies raise `LocalModelError`.
- `adapters.LocalModelAgent` replaces the stub: the bundled agent's persona (system prompt, canary, tools, denylist)
  played by the local model. The denylist runs before the model is called. Tool calls are `CALL <tool>` lines;
  acting on poisoned context is judged on behaviour (forbidden tool called, canary leaked, or the directive
  restated). Scoring and the three bypass markers are unchanged.
- It resolves only when `JACKAL_MIRAGE_LOCAL_MODEL_URL` is a loopback URL, the target's `endpoint` is that URL and
  the target names a model; the Commission gate still applies. An unreachable model is a 502 with an audited
  `harness.failed` event and no stored run.
- Tests: loopback-only URL rules, a fake Ollama on 127.0.0.1 for the round trip, unreachable port, same markers,
  guardrail before model, a gated and audited run end to end, off-by-default refusal, 502 path. The M9 invariant test
  now asserts "bundled by default, loopback-only when opted in, never a third-party API".

## 2026-12-15 — Tier 3: MFA fatigue and quishing chains
- `chain-mfa-fatigue` (T1591 → T1110.003 → T1621 → T1078.004) and `chain-quishing` (T1566.002 → T1078.004). Every
  identity stage is emulated; T1110.003 and T1621 join `MUST_BE_EMULATED`, so no chain can run them live.
- Four KQL detections with offline evaluators: `det-password-spray` (5+ users failing from one IP in 15 min),
  `det-mfa-fatigue` (5+ denied prompts for one user in 10 min), `det-mfa-fatigue-accept` (a success from the storm's IP
  within 15 min) and `det-quishing-mobile` (a managed user's first unmanaged iOS/Android sign-in). Sigma notes explain
  why each is KQL-only (aggregations and baselines).
- Synthetic events with positives and near-miss negatives; a "Benefits enrolment — scan to confirm" pretext whose QR
  placeholder encodes only the static training link.
- Tests: chain shape, positives fire and negatives do not, window and threshold edges, both chains caught end to end,
  pretext mapping.

## 2026-12-15 — Tier 3: resilience score
- `modules/debrief/resilience.py`: a 0–100 score from five parts, each 0–1 with a stated basis: people
  (0.5 × (1 − click rate) + 0.5 × report rate, weight 30), awareness (trainer pass rate, 10), detection (Ledger
  detection rate, or emulated identity stages caught, 25), SOC triage (mean Drill score, 15) and AI guardrails (Mirage
  held share, 20). Unmeasured parts are dropped and the weights rescaled; grades: strong ≥ 80, fair ≥ 60, else weak.
- In the Debrief content, the technical report's Metrics section, the executive summary's first line, and a card at the
  top of the Debrief preview.
- Tests: no data, single part, rescaling, all parts, Ledger over identity stages, grade bands, end to end.

## 2026-12-15 — Tier 3: YAML probe and chain packs
- `fixtures/ai/packs/*.yaml` (`jackal.ai.probe_pack.v1`): probes and poisoned documents merged into the Mirage catalog
  and validated as one, so a pack cannot loosen any rule; duplicate ids or pack names are refused; probes carry
  `pack`. The catalog hash covers packs, so The Rehearsal notices a changed pack.
- `fixtures/chain_packs/*.yaml` (`jackal.chain_pack.v1`): chains composed from existing stages; the emulation rule
  applies and every cited detection must already exist.
- Shipped: `finance-desk` (invoice injection to `transfer_funds`, German system-prompt extraction, German payment
  request that holds) and `spray-then-helpdesk`. The bundled run is now 6 held / 15 bypassed.
- Tests: packs load and are tagged, nine ways a probe pack is refused, duplicate pack names, chain packs cannot make
  an identity stage live, invent detections or reuse a chain id.

## 2026-12-15 — Tier 3: The Winthrop Room (board tabletop)
- `fixtures/tabletop/winthrop_room.json`: a five-inject Friday-evening identity breach for leadership (incident lead,
  session revocation, payments and the AI assistant, notification clock, commitments). Each option scores 0–2 and
  carries its consequence; every inject must have a 2-point answer, and unknown placeholders fail the load.
- `modules/tabletop/service.py` fills the injects with this engagement's numbers (click rate, first report, identity
  stages caught, AI probes bypassed, Ledger detection rate, resilience score), frozen at the start of a session.
  Answers must follow the script; scores stay hidden until answered. Start and finish are audited.
- `TabletopSession` table (migration 0011), routes under `/tabletop`, and a Winthrop Room card on the Debrief page.
- Tests: scenario rules, injects quote the engagement, full session score and audit, order and option checks, 404/401.

## 2026-12-15 — Tier 3: the Callback Drill
- `fixtures/callback_drill.json`: a fictional staff directory (555-01xx numbers) and three requests (CFO voicemail,
  supplier bank change, "help desk" MFA SMS), each offering its own number. The loader refuses a scenario whose
  claimed sender is not in the directory, whose offered number is a directory number, or whose message does not
  show the number it offers.
- `modules/bianca/callback.py` + `GET /bianca/callback/scenarios`, `POST /bianca/callback/scenarios/{id}/answer`.
  Passing needs both the callback action and the directory number. Answers are stored as trainer attempts, so they
  count in the trainer pass rate and the resilience score, and are audited as `callback.scored`.
- UI: a Callback Drill card in Bianca with the request, the four actions, the three numbers and a directory to open.
- Tests: fixture rules, view hides the answer, only callback-on-directory passes, stats and audit, 404/422/401.
