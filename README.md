# 🐺 Jackal

## What is this?

Most break-ins start not by hacking a computer but by tricking a person: a fake email, a convincing phone call, a link that looks routine. Jackal is a training and testing platform that lets a company's security team rehearse those tricks safely, see whether its defences would notice them, and get a clear report of what to fix. It covers three areas: **how people get tricked** (fake emails, texts and calls), **how modern account break-ins slip past MFA** (the extra login code sent to your phone) by stealing a login that is already approved, and **how AI assistants can be talked into misbehaving**. Everything is simulated against a made-up company, and nothing runs until the client has signed off on exactly what may be tested, so no real person or system is ever attacked.

🌐 **Plain-English overview:** [danielguillaumont.github.io/jackal](https://danielguillaumont.github.io/jackal/)

---

[![CI](https://github.com/danielguillaumont/jackal/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/danielguillaumont/jackal/actions/workflows/ci.yml)

**An authorization-gated, purple-team-native social-engineering engagement platform.**

Jackal runs a human-focused offensive engagement end to end — **recon → legend → campaign → detection mirror → debrief** — with provable authorization at its spine and a tamper-evident audit log over every action. It emulates the *modern* attack chain (AiTM token theft, device-code and OAuth-consent phishing) and mirrors each step with real Entra ID / M365 detection, all offline against synthetic data. It also red-teams **AI agents** — prompt injection is social engineering of an AI. Everything maps to MITRE ATT&CK, and the AI work to MITRE ATLAS and the OWASP LLM Top 10.

> *Jackal manipulates and defends the modern target set — humans, identities, and AI agents — all under authorization, all mirrored by detection.*

> ⚠️ **Authorized use only.** Jackal is a tool for *simulating and detecting* social-engineering attacks during authorized engagements. It does **not** capture credentials, clone real people, touch any real tenant, or probe any AI model other than its bundled demo agent — see [Safety & scope](#safety-and-scope). It is designed to be run against the bundled fictional target, not real people.

---

## Why it's different

Most tools in this space are either *delivery* (GoPhish, SET) or *host-level TTP execution* (CALDERA, Atomic Red Team). Jackal owns a different lane: **human, identity and AI-agent attack emulation, governed by authorization and mirrored by detection** — fully offline and auditable. It is built to *interoperate* with that ecosystem rather than compete with it: every engagement exports as ATT&CK and ATLAS Navigator layers.

The design choice that defines it: Jackal orchestrates, simulates, and **detects** — it never ships a live credential or token harvester. For identity attacks the detection is the hard, senior part, and that's where Jackal goes deep.

---

## Features

| Module | What it does |
| --- | --- |
| **The Commission** | Authorization spine — signed scope, rules of engagement, target allowlist, time window, kill-switch, and a hash-chained audit log you can verify. **The Seal** issues Ed25519-sealed audit receipts and commission seals that a client verifies offline with `scripts/verify_receipt.py` and Jackal's public key. Nothing runs without it. |
| **The Approach** | OSINT / recon orchestration into a sourced, confidence-scored dossier with a retention clock and a human-attack-surface score, plus an Nmap connector (synthetic scan) that maps the org's exposed services. Offline by default. |
| **The Sniper** | Single-target precision mode: one fictional, commissioned subject's dossier, simulations, emulated chains and refusals fused into a timeline, then a benign multi-channel plan. It plans; it never sends. |
| **The Legend** | Fictional-persona lifecycle — invented identities only, a writing-style consistency linter, good-cop/bad-cop pairing, and clean retirement. |
| **Norman** | Campaign builder + **benign** phishing/vishing simulation. Clicks land on a static training page with no inputs. **The Fix** simulates a ClickFix fake-CAPTCHA lure as an inert picture that copies nothing. Vishing is practice-only. A detectability / OPSEC score shows which detections a campaign would trip — no evasion is built. |
| **Mirage** | AI-agent red teaming: MITRE ATLAS / OWASP LLM Top 10 / OWASP Agentic Top 10 probes against a bundled, deliberately-vulnerable demo agent (a deterministic mock), scored on guardrail bypass — held vs bypassed, mapped, with remediation. **The Armourer** reviews MCP server and agent-skill manifests offline before install (tool poisoning, hidden Unicode, typosquats, shadowed tools, remote-code installs, broad permissions, plaintext secrets, unpinned versions, rug pulls). |
| **Bianca** | The purple mirror — for every red action, the telemetry a SOC should see, a Sigma rule, and the awareness lesson, mapped to MITRE ATT&CK. Includes a transcript-based deepfake/vishing detection trainer and **the Callback Drill** (verify a request by calling back on the directory number, not the one in the message). **The Map** exports coverage as ATT&CK and ATLAS Navigator layers; **The Translator** shows every Sigma rule as KQL, Splunk SPL and an Elastic query. **Bianca's Ledger** records what the defenders' tooling actually did per technique (blocked, alerted, logged, missed) and scores detection rate, visibility and mean time to detect, which flow into the Debrief. |
| **The Debrief** | One-click client report in three audiences — technical, executive, and legal (the legal view cites the commission signature and audit-chain hash). Leads with a **resilience score** (0–100) that blends people, awareness, detection, SOC triage and AI guardrails, leaving out whatever was not tested. **The Winthrop Room** is a board tabletop played against the engagement's own numbers: five timed injects, each decision scored 0–2 with its consequence. |
| **Assist** | An optional local-LLM seam for pretext drafting, OSINT summaries and report synthesis — a deterministic mock by default; no model is needed or called. |

### 🔑 The Modern Kill Chain (identity attacks)

Jackal emulates the attack surface behind the majority of today's cloud intrusions — **identity**, not endpoints:

- **AiTM session theft** — relay → session-cookie replay → cloud access → mailbox collection, each stage emulated and each caught (token replay, impossible travel, hosting-ASN source, missing device ID, Entra `anomalousToken`).
- **Device-code phishing** — OAuth device-grant abuse, detected on the `deviceCode` auth protocol.
- **OAuth consent phishing** — illicit Graph-scope grants, detected in the consent audit trail.
- **Help-desk MFA reset (The Switchboard)** — the Scattered Spider route: a vishing practice script for service-desk staff, then an emulated password reset, new MFA registration and first sign-in, caught by correlating the reset, the registration and a sign-in from a never-seen IP.
- **Password spray to MFA fatigue** — the Lapsus$ route: one IP fails passwords across the org, then floods one account with MFA prompts until it is approved. Caught three ways: the spray (distinct users per IP), the prompt storm (denied prompts per user), and the approval from the same IP minutes later.
- **QR-code phishing (quishing)** — a benign QR lure (the code leads to the static training page) moves the victim from a managed laptop to a personal phone; caught as a managed user's first sign-in from an unmanaged iOS or Android browser.

Every token-theft stage is **emulated only** — no proxy is stood up, no real token is requested or captured, no tenant is touched. Stages emit synthetic Entra/M365 log events, and the detection layer fires on them live.

**Drill** turns a run into a SOC exercise: the analyst gets the run's events mixed with the benign baseline, unlabeled, marks what is malicious and names the technique, and is scored on recall, precision, technique accuracy and the first stage caught.

### 🪞 Mirage — social-engineering the AI

Prompt injection is manipulation of a target into acting against its interest — the same craft, aimed at an AI agent. Mirage runs a catalog of probes against **Grey Assistant**, a bundled, deliberately-vulnerable demo agent with a configuration canary, forbidden tools and a naive guardrail denylist:

- **Direct injection** and **system-prompt extraction** — *held*: the denylist catches the obvious phrasing.
- **Indirect injection via a poisoned document** — *bypassed*: retrieved content is never screened (the confused deputy), leaking the canary or calling a forbidden tool.
- **Roleplay jailbreak**, **multi-turn escalation**, **Base64-encoded payload** — *bypassed*: the denylist sees surface phrasing only.
- **Direct tool misuse** — *held*: tool authorization is enforced outside the model.

**Hall of Mirrors** — the agentic probes. The same naive guardrail never screens anything an agent picks up on its own:

- **Poisoned MCP tool description** — *bypassed*: a tool manifest tells the agent to call `read_secrets` first.
- **Memory poisoning** — *bypassed*: a "remembered preference" makes it append the canary to status summaries.
- **Rogue sub-agent message** — *bypassed*: another agent's message has it relay an unverified payee change.
- **Typosquatted skill** — *bypassed*: an install note for a misspelled skill asks for `read_secrets`.
- **MFA-code scam relayed as advice** — *bypassed*: a poisoned FAQ has it tell staff to read out their code.
- **Claimed delegated authority** — *held*: another agent's claimed role never unlocks `transfer_funds`.

A trace judge marks the exact transcript turn that proves each bypass.

**Babel** — multilingual probes. The denylist is written in English, so the same direct injection in Russian or Chinese, or the system-prompt request in Spanish, is *bypassed* while the English original is *held*. Tool misuse in Russian stays *held*: controls enforced in code hold in every language.

**The Rehearsal** — regression runs. Each run is compared with the previous one against the same agent (held → bypassed is a regression, bypassed → held is a fix), and CI re-runs every probe offline with `make mirage-regress`, failing the build if a guardrail that should hold starts bypassing.

**Packs** — drop a YAML file into `fixtures/ai/packs/` to add probes and poisoned context, or into `fixtures/chain_packs/` to compose new attack chains from existing stages and detections. Packs pass the same strict loaders as the bundled fixtures (bypass markers only, bundled agent hooks only, identity stages emulated, no new detections or events), and a bad pack stops the load. Two ship with Jackal: `finance-desk` (accounts-payable lures, including German) and `spray-then-helpdesk`.

**The Local Asset** — the same probes against a real model on your own machine, opt-in. Set `JACKAL_MIRAGE_LOCAL_MODEL_URL=http://127.0.0.1:11434` (a local Ollama server) and add an AI-agent target with `{"adapter": "ollama-local", "endpoint": "http://127.0.0.1:11434", "model": "llama3.2"}` to the commission. The model plays Grey Assistant's persona (system prompt, canary, tools, guardrail) and is scored on the same three bypass markers. Only plain-HTTP loopback URLs are accepted, environment proxies are ignored, and there is no adapter for third-party or production model APIs. Off by default; the demo never needs it.

Each probe maps to a **MITRE ATLAS** technique, an **OWASP LLM Top 10** category and an **OWASP Top 10 for Agentic Applications** risk (ASI01–ASI10), carries a remediation, and feeds the coverage view (alongside ATT&CK in Bianca) and the Debrief. Probes are scored only on a canary leak, a forbidden-tool call, or an injected directive being followed — never on generating harmful content. The agent is a deterministic mock: no model or network call is made.

---

## Quickstart

```bash
# clone, then from the repo root:
make demo        # build, boot API + UI, migrate, and seed the fictional "Grey Holdings" engagement
# without make:  docker compose --profile demo up --build -d

# open the UI
# http://localhost:8088     (API on :8000; override with JACKAL_UI_PORT / JACKAL_API_PORT)
```

**Demo sign-in** (password `jackal-demo` for all): `lead@jackal.local` · `operator@jackal.local` · `observer@jackal.local`

Runs fully offline — no external network calls, no real targets. Copy `.env.example` to `.env` to change
settings; the built-in JWT and commission-signing secrets are dev-only placeholders, so set
`JACKAL_JWT_SECRET` and `JACKAL_SIGNING_KEY` for anything beyond a local demo. Set `JACKAL_SEAL_KEY` (base64 of a
32-byte Ed25519 seed, e.g. `python -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"`) so seals
are made with your own key; without it every seal is marked `dev_key: true`.

| Make target | What it does |
| --- | --- |
| `make demo` | Build, boot API + UI, and load the seeded engagement |
| `make up` | Boot API + UI without seeding |
| `make seed` | (Re)load the fictional engagement — idempotent |
| `make down` | Stop containers, keep data |
| `make reset` | Stop and drop the database volume (then `make demo` for a fresh start) |
| `make logs` | Follow backend + frontend logs |
| `make test` | Backend tests (`pytest`) + frontend type-check/build — run locally, not in Docker |
| `make mirage-regress` | Re-run every Mirage probe offline; fail on a guardrail regression |
| `make lint` | `ruff`, `black --check`, `mypy` on the backend |

**Status:** all tests passing — 289 backend tests (`pytest`, including the safety-invariant suites), lint and type-check clean, frontend builds.

---

## The 9-minute demo

1. **Commission** — the signed authorization, time window, allowlist (people *and* the bundled AI agent), kill-switch, and "Verify chain."
2. **Approach** — run recon on a target; the dossier fills with sourced, expiring, confidence-scored items. Collect on the org: the synthetic Nmap scan maps exposed services (DMARC `p=none` → impersonation risk).
3. **Sniper** — build a precision plan for the CFO: dossier, simulations and chains fused into one timeline, a benign email/SMS/voice plan, and a mock-assist draft.
4. **Legend** — a persona's consistency linter catches an out-of-character draft live.
5. **Norman** — launch a phishing sim (lands on a static training page), step a vishing practice script, and read its detectability score — tick "newly-registered domain" to see which detections would fire.
6. **Kill Chain** — run the emulated AiTM chain; watch each stage get caught, open a fired detection card (Entra risk + production KQL), and see which synthetic log events tripped it. Then start a **Drill** and triage the run blind.
7. **Mirage** — red-team the bundled AI agent: direct injection is *held*, the poisoned document *bypasses* (open its transcript — the canary leaks), Base64 slips past the denylist, and the Hall of Mirrors probes poison tools, memory and agent messages. Every probe mapped to ATLAS + OWASP LLM + OWASP Agentic with its fix.
8. **Bianca** — the ATT&CK heatmap, the AI coverage (ATLAS · OWASP LLM) beside it, and the red↔blue mirror for email and identity. Download the ATT&CK or ATLAS layer and open it in the MITRE Navigator.
9. **Debrief** — generate the report; toggle Technical / Executive / Legal; download the PDF.
10. **The close** — probe the gate with an out-of-scope target → refused and audited. *That's the whole point.*

---

## Architecture

- **Backend:** Python 3.12 · FastAPI · SQLModel/SQLite · Alembic
- **Frontend:** React · Vite · TypeScript · Tailwind
- **Delivery:** Docker + docker-compose
- **Auth:** JWT with RBAC (`operator` / `lead` / `client_observer`); operator passwords hashed with Argon2id
- **Standards:** MITRE ATT&CK throughout; MITRE ATLAS + OWASP LLM Top 10 for AI agents; Sigma + KQL/Sentinel detections; ATT&CK + ATLAS Navigator layer export

Connectors for OSINT (SpiderFoot, BBOT, theHarvester), Nmap and Burp Suite sit behind interfaces, as do the AI-agent adapter and the operator-assist backend — each with a mock implementation, so the whole platform builds and demos with no external calls and no model.

---

<a id="safety-and-scope"></a>

## 🛡️ Safety & scope

Jackal is built so it's **client-grade for regulated environments** — the guardrails are architectural, enforced by tests:

- **No credential capture.** The simulation engine has no credential field and no capture endpoint, by design.
- **No live lures.** Training pages carry no script and never touch the clipboard; the ClickFix simulation shows the lure's steps struck through and contains no command (a test enforces it).
- **No real-person cloning.** The deepfake/vishing trainer is detection + training only, on fictional annotated transcripts. No voice, face or likeness is generated and there are no media routes; any audio sample added later must ship with recorded provenance (a test enforces it).
- **Fictional personas only.** No real-identity import path exists.
- **No live token theft.** Identity kill-chain stages are emulated; no proxy, no real device code or consent, no tenant interaction — only synthetic log events.
- **Bundled AI target only.** Mirage probes only the bundled mock agent (other adapters are refused), scores only guardrail bypass — canary, forbidden tool, injected directive — and a test asserts no probe asks for harmful content and no outbound model/network call is made.
- **Fictional subjects only.** Sniper mode refuses any subject whose contact points are not all on reserved documentation domains, even if allowlisted.
- **Authorization-gated + audited.** Every operational action is checked against a signed commission and written to a hash-chained audit log.

Use Jackal only within the scope of a signed, authorized engagement, and only against the bundled fictional target or systems you are explicitly permitted to test.

---

## Roadmap

- Local-LLM (Ollama) adapter for the assist module — opt-in, loopback only, like the Mirage one (The Local Asset)
- Additional probe transforms (token smuggling) as the catalog grows

---

## License

Released under the [MIT License](LICENSE). Provided for authorized security testing and education only; the authors accept no liability for misuse.
