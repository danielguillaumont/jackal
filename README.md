# 🐺 Jackal

**An authorization-gated, purple-team-native social-engineering engagement platform.**

Jackal runs a human-focused offensive engagement end to end — **recon → legend → campaign → detection mirror → debrief** — with provable authorization at its spine and a tamper-evident audit log over every action. It emulates the *modern* attack chain (AiTM token theft, device-code and OAuth-consent phishing) and mirrors each step with real Entra ID / M365 detection, all offline against synthetic data. Everything maps to MITRE ATT&CK.

> ⚠️ **Authorized use only.** Jackal is a tool for *simulating and detecting* social-engineering attacks during authorized engagements. It does **not** capture credentials, clone real people, or touch any real tenant — see [Safety & scope](#-safety--scope). It is designed to be run against the bundled fictional target, not real people.

---

## Why it's different

Most tools in this space are either *delivery* (GoPhish, SET) or *host-level TTP execution* (CALDERA, Atomic Red Team). Jackal owns a different lane: **human + identity attack emulation, governed by authorization and mirrored by detection** — fully offline and auditable. It exports ATT&CK Navigator layers, so it *interoperates* with that ecosystem rather than competing with it.

The design choice that defines it: Jackal orchestrates, simulates, and **detects** — it never ships a live credential or token harvester. For identity attacks the detection is the hard, senior part, and that's where Jackal goes deep.

---

## Features

| Module | What it does |
| --- | --- |
| **The Commission** | Authorization spine — signed scope, rules of engagement, target allowlist, time window, kill-switch, and a hash-chained audit log you can verify. Nothing runs without it. |
| **The Approach** | OSINT / recon orchestration into a sourced, confidence-scored dossier with a retention clock and a human-attack-surface score. Offline by default. |
| **The Legend** | Fictional-persona lifecycle — invented identities only, a writing-style consistency linter, good-cop/bad-cop pairing, and clean retirement. |
| **Norman** | Campaign builder + **benign** phishing/vishing simulation. Clicks land on a static training page with no inputs. Vishing is practice-only. |
| **Bianca** | The purple mirror — for every red action, the telemetry a SOC should see, a Sigma rule, and the awareness lesson, mapped to MITRE ATT&CK. Includes a transcript-based deepfake/vishing detection trainer. |
| **The Debrief** | One-click client report in three audiences — technical, executive, and legal (the legal view cites the commission signature and audit-chain hash). |

### 🔑 The Modern Kill Chain (identity attacks)

Jackal emulates the attack surface behind the majority of today's cloud intrusions — **identity**, not endpoints:

- **AiTM session theft** — relay → session-cookie replay → cloud access → mailbox collection, each stage emulated and each caught (token replay, impossible travel, hosting-ASN source, missing device ID, Entra `anomalousToken`).
- **Device-code phishing** — OAuth device-grant abuse, detected on the `deviceCode` auth protocol.
- **OAuth consent phishing** — illicit Graph-scope grants, detected in the consent audit trail.

Every token-theft stage is **emulated only** — no proxy is stood up, no real token is requested or captured, no tenant is touched. Stages emit synthetic Entra/M365 log events, and the detection layer fires on them live.

---

## Quickstart

```bash
# clone, then from the repo root:
docker compose up --build
make reset && make demo        # loads the fictional "Grey Holdings" engagement

# open the UI (default port is configurable via JACKAL_UI_PORT / JACKAL_API_PORT)
# http://localhost:8080
```

**Demo sign-in:** `lead@jackal.local` / `jackal-demo`

Runs fully offline — no external network calls, no real targets.

---

## The 6-minute demo

1. **Commission** — the signed authorization, time window, allowlist, kill-switch, and "Verify chain."
2. **Approach** — run recon on a target; the dossier fills with sourced, expiring, confidence-scored items.
3. **Legend** — a persona's consistency linter catches an out-of-character draft live.
4. **Norman** — launch a phishing sim (lands on a static training page) and step a vishing practice script.
5. **Kill Chain** — run the emulated AiTM chain; watch each stage get caught, open a fired detection card (Entra risk + production KQL), and see which synthetic log events tripped it.
6. **Bianca** — the ATT&CK coverage heatmap and the red↔blue mirror for email and identity.
7. **Debrief** — generate the report; toggle Technical / Executive / Legal; download the PDF.
8. **The close** — probe the gate with an out-of-scope target → refused and audited. *That's the whole point.*

<!-- TODO: add a short screen-capture GIF here, e.g. docs/demo.gif -->

---

## Architecture

- **Backend:** Python 3.12 · FastAPI · SQLModel/SQLite · Alembic
- **Frontend:** React · Vite · TypeScript · Tailwind
- **Delivery:** Docker + docker-compose
- **Auth:** JWT with RBAC (`operator` / `lead` / `client_observer`); operator passwords hashed with Argon2id
- **Standards:** MITRE ATT&CK throughout; Sigma + KQL/Sentinel detections; ATT&CK Navigator export

Connectors for OSINT (SpiderFoot, BBOT, theHarvester) and Burp Suite sit behind interfaces, with mock implementations so the whole platform builds and demos with no external calls.

---

## 🛡️ Safety & scope

Jackal is built so it's **client-grade for regulated environments** — the guardrails are architectural, enforced by tests:

- **No credential capture.** The simulation engine has no credential field and no capture endpoint, by design.
- **No real-person cloning.** The deepfake/vishing trainer is detection + training only — synthetic/consented samples with recorded provenance, no generation.
- **Fictional personas only.** No real-identity import path exists.
- **No live token theft.** Identity kill-chain stages are emulated; no proxy, no real device code or consent, no tenant interaction — only synthetic log events.
- **Authorization-gated + audited.** Every operational action is checked against a signed commission and written to a hash-chained audit log.

Use Jackal only within the scope of a signed, authorized engagement, and only against the bundled fictional target or systems you are explicitly permitted to test.

---

## Roadmap

- ATT&CK Navigator JSON export of exercised techniques
- Optional local-LLM (Ollama) assist for pretext and report drafting — gated, audited, authorized-only
- AI red-teaming module (MITRE ATLAS / PyRIT / Garak, prompt-injection of AI agents)

---

## License

<!-- TODO: choose a license (MIT is a reasonable default) and add a LICENSE file. -->
Released under the MIT License. Provided for authorized security testing and education only; the authors accept no liability for misuse.
