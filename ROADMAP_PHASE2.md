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

Status reflects a full audit of the shipped M8 (identity kill-chains + detections) and M9 (Mirage
AI red-team) work. Most of this program was already built in earlier phases; the genuine gaps are
called out as **partial** or **missing** and are the Phase-2.1 build targets.

1. **AiTM / token-theft sim + token-replay detection pack** — T1557 / T1539 / T1550.004.
   **partial**: the `chain-aitm` kill-chain (emulated, no live proxy) and the detections
   `det-token-replay`, `det-anomalous-token`, `det-hosting-asn`, `det-missing-deviceid` are built;
   a dedicated AiTM awareness landing distinct from the telemetry-feeding chain is not.
2. **OAuth illicit-consent & device-code sim + detections** — T1528 / T1566.002. **partial**:
   `chain-consent` and `chain-devicecode` plus `det-consent` / `det-devicecode` are built; no
   standalone consent/device-code awareness landing.
3. **Mirage: indirect prompt-injection engine** — OWASP LLM01; ATLAS; CVE-2025-32711. **built**:
   probes delivered through five context channels (document/RAG, tool_manifest, memory,
   agent_message, skill_registry) via `fixtures/ai/indirect_injection_docs.json`.
4. **Mirage: tool/function-call-abuse & excessive-agency** with scoped mock tools — OWASP LLM06;
   ATLAS AML.T0110. **built**: `transfer_funds` / `read_secrets` forbidden-tool probes + the
   `finance-desk` pack.
5. **Deepfake finance-approval tabletop + out-of-band verification drill** — T1566.004. **partial**:
   the callback-verification drill (`callback.py`, scores calling back on the *directory* number)
   and the Winthrop Room tabletop are built; a purpose-built deepfake-finance tabletop is not.
6. **Help-desk "Scattered Spider" scenario pack + identity detections** — T1656 / T1199 /
   T1556.006 / T1621 / T1451. **built**: MFA re-enrollment, push-bombing, and now a **SIM-swap
   branch** (`chain-sim-swap`) with its own detection `det-sim-swap` (new SMS method registered,
   then an SMS-satisfied sign-in from a new IP) that fires offline against the synthetic store.
7. **Mirage: RAG/vector-store & memory-poisoning probes** — OWASP LLM08/LLM04. **built** for
   single-run poisoned RAG + memory context; cross-session persistence is not modelled.
8. **Mirage: MCP / tool-supply-chain poisoning** — ATLAS AML.T0104/T0110; OWASP LLM03. **built**:
   the Armourer static review (AR01–AR10) *and* live `tool_poisoning` / `skill_supply_chain` probes.
9. **ATT&CK Detection-Strategy/Analytic model + Sigma → KQL/SPL/ES|QL compiler** — **built**: the
   Translator compiles a Sigma subset to KQL, SPL and Elastic (Lucene query-string; not yet the
   newer ES|QL piped language) and cross-checks by evaluation. A formal ATT&CK v18
   Detection-Strategy object schema is not yet emitted.
10. **ClickFix / malicious copy-paste detection content** — T1204.004. **built**: detection
    (RunMRU → powershell/mshta, 4104) + lure + `test_clickfix.py`.
11. **Callback / TOAD + RMM-install scenario and detection** — T1566 / T1219 / T1598. **built**:
    the callback/TOAD drill and impersonation detections plus a new **T1219 RMM-install detection**
    (AnyDesk/ScreenConnect/TeamViewer parented by a browser/mail client — the TOAD endgame) with
    multi-backend Sigma.
12. **System-prompt-leakage & unsafe-output-handling probes** — OWASP LLM07/LLM05. **built**:
    LLM07 system-prompt-leakage probes plus a new **LLM05 probe** (p19) where a poisoned document
    directs the agent to echo unsanitized active content into its reply — insecure output handling,
    scored by the existing `followed_injected_directive` marker.
13. **Signed engagement evidence bundle** — *the audit-native differentiator.* **built**:
    `POST /engagements/{id}/evidence-bundle` assembles every signed commission seal, the full
    hash-chained audit receipt, the Ed25519 checkpoints and a verify report into one ZIP whose
    `manifest.json` seals the SHA-256 of every file. `scripts/verify_receipt.py bundle.zip`
    verifies the whole thing offline against a pinned key; the export records one audit event, so
    the receipt inside names its own export.
14. **SEO-poisoning / malvertising fake-installer lure + detection** — T1608.006 / T1583.008.
    **built**: a **T1608.006 detection** for an unsigned installer run from a browser-download path
    masquerading as a known tool, with multi-backend Sigma and an awareness lesson.
15. **Self-defense in CI** — OWASP LLM06/LLM01; ATLAS. **built**: `mirage_regress.py --strict` fails
    the build if any probe expected to be held now bypasses the guardrail (the bundled demo agent;
    Jackal ships no production LLM surface of its own).

## 4. Sequencing

Phase 2 shipped **Tier 0** — the anti-hijack hardening — in full (eight controls, all green on
main): fail-closed boot, Ed25519 audit checkpoints, token revocation, login throttling,
per-engagement entitlement, sniper fiction-gate, body-size limits + supply-chain CI, four-eyes
commissions, dossier encryption at rest, and step-up auth for destructive actions.

The Tier-1 capability program was largely already built in earlier phases (items 3, 4, 6, 8, 9,
10, 15). **Phase 2.1** closes the audited gaps. The **signed evidence bundle (item 13, the audit-native
differentiator)** is built; remaining are the missing detection/probe content: RMM-install/TOAD
(11, built), LLM05 insecure-output-handling probes (12, built), the SEO-poisoning fake-installer
lure (14, built), and the SIM-swap branch (6, built). All of Phase-2.1's buildable gaps are now
closed; the items left **partial** (AiTM/consent awareness landings, a purpose-built deepfake
tabletop, ES|QL output and a formal ATT&CK Detection-Strategy object) are design extensions rather
than missing coverage.
