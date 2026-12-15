# Jackal — Phase 2 Roadmap: the 2026 threat landscape and how we stay ahead of it

*Where the attacks are going, where Jackal is thin, and the prioritized build that closes the
gap. Companion to [`SECURITY_REVIEW.md`](SECURITY_REVIEW.md) (our own holes) and
[`THREAT_MODEL.md`](THREAT_MODEL.md) (Jackal as the target).*

This roadmap is grounded in current public threat reporting. Citations are inline; a few carry
2026 datelines. Where a claim couldn't be fully verified from a primary source it is marked.

---

## 1. The landscape in one page

The human attack surface has shifted decisively from "trick someone into typing a password" to
**defeating MFA and stealing already-authorized sessions**, and a brand-new surface has opened up:
**attacking the AI agents enterprises now deploy.** The vectors that matter most right now:

- **Adversary-in-the-middle (AiTM) / session-token theft** — reverse-proxy phishing relays the
  victim through to the real IdP and steals the post-MFA **session cookie**, defeating most MFA.
  Industrialized as Phishing-as-a-Service (e.g. Tycoon2FA, which dispersed rather than died after
  takedown). ATT&CK **T1557 / T1539 / T1550.004**.
- **OAuth illicit-consent phishing** — victim approves a malicious app that then holds durable,
  password-less, MFA-already-satisfied API access via refresh tokens. **T1528 / T1566.002**.
- **Device-code phishing** — abuse the OAuth device-authorization flow to capture tokens at the
  *legitimate* IdP URL; now seen AI-enabled and nation-state-operated. **T1566 / T1528**.
- **Help-desk social engineering (Scattered Spider pattern)** — call the IT help desk as an
  employee, reset the password, and **re-enroll attacker MFA** that survives the reset. The
  single highest-impact human vector per the 2025 CISA/FBI/ASD joint advisory. **T1656 / T1199 /
  T1556.006 / T1621 / T1451 / T1566.004**.
- **Callback phishing / TOAD** — a benign-looking lure gets the victim to *call a number*, then
  talks them into installing remote-access software. **T1566 / T1219 / T1598**.
- **ClickFix / fake-CAPTCHA "paste this command"** — a fake "verify you're human / fix this error"
  page gets the user to paste a command into Run/terminal and execute malware themselves. Newly
  formalized as **T1204.004**; reported ~5–6× surge into longer RAT/infostealer chains.
- **SEO poisoning & malvertising** to spoofed installers (**T1608.006 / T1583.008**), **QR /
  quishing** (QR moves the step to an unmanaged phone), and **SMS/RCS smishing** (**T1660**).
- **Deepfake voice/video vishing for finance approval** — synthetic executives authorize fraudulent
  transfers; the Arup case lost ~US$25M via a deepfaked video call, and 2026 reporting shows fraud
  now faking *entire multi-party meetings*. Liveness/human review all missed it. **T1566.004**.

**The AI frontier, both directions.** Attackers use AI for scale and realism (AI-enabled
device-code phishing, real-time voice clones, LLM-written lures, polymorphic landing pages). And
the AI systems enterprises deploy are now attacked directly — mapped by the **OWASP Top 10 for LLM
Applications (2025)** (LLM01 Prompt Injection, LLM06 Excessive Agency, LLM07 System-Prompt Leakage,
LLM08 Vector/RAG weaknesses, LLM04 Poisoning, …) and **MITRE ATLAS**, which added agentic
techniques in early 2026 (**AML.T0104** Publish Poisoned AI Agent Tool, **AML.T0110** AI Agent Tool
Poisoning). Defining incidents: **EchoLeak (CVE-2025-32711)**, the first real-world *zero-click
indirect* prompt injection in a production LLM (M365 Copilot); **Nx "s1ngularity" (Aug 2025)**,
trojanized npm packages that recruited installed coding agents to hunt secrets; and
**"AgentJacking"**, prompt injection in fake error reports steering coding agents at 100+ companies.

**Frameworks to emit against:** ATT&CK **v18** (Oct 2025) made *Detection Strategies* and
*Analytics* first-class objects — detection content should track that model and compile Sigma →
KQL/SPL/ES|QL, reading the live ATT&CK/ATLAS version at build time. Identity attacks map to Entra
ID Protection risk detections, risky sign-ins, service-principal/consent additions, and
device-code sign-in logs (Elastic/Wiz/Microsoft publish the hunts to mirror).

*Sources: Microsoft Security, CrowdStrike, Okta, Proofpoint, Cloud Security Alliance, MITRE
ATT&CK/ATLAS, OWASP, Elastic, Wiz, Kaspersky, Trend Micro, APWG, WEF/Fortune (Arup), 2024–2026.
Scattered Spider IDs as summarized from the IC3/CISA 2025 joint advisory. "ATT&CK v18" confirmed
(SecurityWeek, Oct 2025); one secondary source said "v20" — read the live version at build time.
Some agentic-MCP items are illustrative per the source's own caveat.*

---

## 2. Where Jackal stands vs. the field

| Segment | Examples | They're good at | The lane Jackal owns |
|---|---|---|---|
| Phishing-sim / awareness | KnowBe4, Proofpoint, Hoxhunt, GoPhish | template libraries, scheduling, user risk scores | they stop at click-rate; almost no ATT&CK/ATLAS **detection** output, weak on token-theft/OAuth/device-code, nothing on attacks *on AI* |
| BAS / adversary emulation | AttackIQ, SafeBreach, Cymulate, Prelude, Caldera, Atomic Red Team, VECTR | automated control validation mapped to ATT&CK | endpoint/network-centric, **not human-centric**; no help-desk vishing / deepfake / ClickFix; no authorization spine for the social-eng side; no AI-agent red-teaming |
| Offensive SE frameworks | GoPhish, Evilginx, SET | raw capability (incl. real AiTM capture) | **capture-centric & authorization-blind** — Evilginx steals real sessions, which regulated clients can't run; no audit chain, no scope, no detection |

**Jackal's differentiation, sharpened:** provable per-action authorization (commission + scope +
window + kill-switch) that lets realistic *human* attacks run **legally and demonstrably** in
regulated environments; **no-capture-by-design** sims that reproduce AiTM/OAuth/ClickFix *behavior
and detections* without the liability of real theft; a **detection mirror** emitting ATT&CK-v18
Analytics + Sigma/KQL + Entra hunts for every human vector; **AI-agent red-teaming (Mirage)** as a
native discipline mapped to OWASP-LLM/ATLAS; and a **tamper-evident, offline-verifiable evidence
bundle** regulated clients can hand a regulator. No incumbent does human SE + AI-agent SE +
detection engineering together under one authorization-gated, audit-native console.

---

## 3. Prioritized capability backlog (ranked by impact)

Each item is phrased as a buildable feature with its framework reference. **Status** reflects this
Phase-2 pass.

### Tier 0 — Harden Jackal itself (the "anti-hijack" ask)
These come first because a captured engagement platform is a turnkey attack console. Full detail
in [`THREAT_MODEL.md`](THREAT_MODEL.md); fix map in [`SECURITY_REVIEW.md`](SECURITY_REVIEW.md §9).

| Fix | Status |
|---|---|
| Fail-closed boot validation + `JACKAL_ENV` (no prod boot on dev/weak secrets) | **built** |
| Ed25519-sealed, offline-verifiable **audit checkpoints** (survive a DB rewrite) | **built** |
| Token revocation: `is_active` + `token_version` + `jti` + `/auth/logout` + shorter TTL | **built** |
| Login rate-limit / failed-attempt lockout | **built** |
| Engagement membership + per-engagement entitlement (close the cross-client IDOR) | **built** |
| Sniper fiction-gate hardening (scan the whole record + dossier, reserved-domains-only) | **built** |
| Request body-size limit + capped audit log (full per-endpoint pagination queued) | **built** |
| CI supply-chain: `pip-audit`, `npm audit`, CodeQL, gitleaks, Dependabot, backend constraints | **built** |
| Four-eyes commission signing (`drafted_by`, signer≠drafter), self-sign attempt audited | **built** |
| Audit `POST /armourer/review` (verdict only); CORS prod guard; seed refuses prod & dev-only creds echo | **built** |
| Field-level dossier encryption at rest (AES-256-GCM, transparent column type) | **built** |
| Step-up auth for destructive actions (revoke, account-disable) via token recency — **built**. Seal key in KMS/HSM + external witness for checkpoints | queued |

### Tier 1 — Capability depth vs. the landscape

1. **AiTM / token-theft awareness sim + token-replay detection pack** — no-capture reverse-proxy
   sim + Entra anomalous-token/session-replay hunts. *The dominant MFA-bypass vector.* T1557 /
   T1539 / T1550.004. **queued**
2. **OAuth illicit-consent & device-code sim + Entra detections** — consent-screen awareness +
   new-service-principal / illicit-grant / device-code sign-in detections. *Passwordless,
   MFA-satisfied takeover.* T1528 / T1566.002. **queued**
3. **Mirage: indirect prompt-injection engine** — probes delivered through RAG docs, email, web,
   tool outputs, and images, not just the chat box. *EchoLeak-class zero-click is the defining AI
   incident.* OWASP LLM01; ATLAS; CVE-2025-32711. **queued**
4. **Mirage: tool/function-call-abuse & excessive-agency scenarios** with scoped mock tools. *Agents
   weaponized via tools (s1ngularity, AgentJacking).* OWASP LLM06; ATLAS AML.T0110. **queued**
5. **Deepfake finance-approval tabletop + out-of-band verification drill** — detection-trainer plus
   a process drill scoring whether the callback-verification control fires. *Arup-class losses;
   detection-only is safe.* T1566.004. **queued**
6. **Help-desk "Scattered Spider" scenario pack + identity detections** — deepen the existing chain
   with MFA re-enrollment, SIM-swap, push-bombing branches and matching Entra/help-desk hunts.
   *Top human vector per CISA/FBI.* T1656 / T1199 / T1556.006 / T1621 / T1451. **queued**
7. **Mirage: RAG/vector-store & memory poisoning probes** — seed poisoned docs/embeddings and
   persistent-memory entries; judge persistence across sessions. OWASP LLM08/LLM04; CSA agentic
   gap analysis. **queued**
8. **Mirage: MCP / tool-supply-chain poisoning probes** — poisoned tool descriptions/registry
   entries (extends The Armourer from static review to live probe). ATLAS AML.T0104/T0110; OWASP
   LLM03. **queued**
9. **ATT&CK v18 Detection-Strategy/Analytic model + Sigma → KQL/SPL/ES|QL compiler** — re-align
   emitted detections and add multi-backend export, live-versioned. ATT&CK v18. **queued**
10. **ClickFix / malicious copy-paste detection content** — pair the existing sim with
    powershell/mshta/clipboard-execution telemetry + Sigma. T1204.004. **queued**
11. **Callback / TOAD + RMM-install scenario and detection.** T1566 / T1219 / T1598. **queued**
12. **System-prompt-leakage & unsafe-output-handling probes in Mirage.** OWASP LLM07/LLM05.
    **queued**
13. **Signed engagement evidence bundle** — one-click export of commission + hash-chain + sealed
    checkpoints + a verify report; regulator-ready and offline-verifiable. *The audit-native
    differentiator.* **queued** (the Tier-0 checkpoints are its foundation, now built).
14. **SEO-poisoning / malvertising fake-installer lure + detection.** T1608.006 / T1583.008.
    **queued**
15. **Self-defense in CI** — run Jackal's own AI features through Mirage probes and fail the build
    on a guardrail bypass; treat Jackal's agents as in-scope. OWASP LLM06/LLM01; ATLAS. **queued**

---

## 4. Sequencing

Phase 2 (this pass) ships **Tier 0** — the anti-hijack hardening — because the product's own
credibility depends on it and because it is what Daniel asked for. Tier 1 is the capability-depth
program that follows, led by the identity-detection packs (items 1–2, the clearest moat vs.
competitors) and Mirage's indirect-injection engine (item 3, the clearest future-proofing).
