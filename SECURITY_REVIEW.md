# Jackal — Ruthless Security & Design Review (Phase 2)

*A deliberately harsh internal critique. The point is to find the holes before an interviewer,
a pentester, or an attacker does. Nothing here is hypothetical hand-waving — every finding cites
the code as it stood at the start of Phase 2 (commit `978c38f`).*

> Read this with [`THREAT_MODEL.md`](THREAT_MODEL.md) (what an attacker does with each hole) and
> [`ROADMAP_PHASE2.md`](ROADMAP_PHASE2.md) (what we build next and why).

---

## 0. The one-paragraph verdict

Jackal has a genuinely good *concept* and a clean module architecture, and its headline safety
invariants (no credential capture, no real-person cloning, fictional personas) are real and
tested. But the **security spine it advertises — "provable authorization" and a "tamper-evident
audit log" — does not actually hold against the one adversary the product is all about: someone
who gains control of the Jackal instance itself.** The authorization signatures and the audit
chain are both keyed by a *single shared secret that ships in this public repo as a working
default*, and the audit chain is a plain unkeyed SHA-256 chain that anyone who can write the
database can rewrite from scratch and re-hash. On top of that, the app has **no multi-tenancy
isolation**: any authenticated operator can read and mutate every client's dossiers, personas,
and reports. For a tool that holds OSINT on people and is pitched at *regulated* clients, those
are not rough edges — they are the product's core claims failing. Phase 2 fixes them.

---

## 1. The spine doesn't hold against a compromised instance

This is the big one, because "what if a bad guy takes control of Jackal?" is the exact question
the product exists to help clients ask about *their* systems.

### 1.1 Dev-default secrets, shipped in a public repo, with no boot guard
`backend/app/core/config.py` hard-codes working defaults:
- `jwt_secret = "dev-only-change-me-in-env-0123456789"`
- `signing_key = "dev-only-commission-signing-key"`
- `seal_key = ""` → the Ed25519 **seal is derived from `signing_key`** when unset.

Nothing refuses to boot, or even warns, when these are left at the defaults: `create_app()` has no
lifespan/startup check, `scripts/seed.py` doesn't check, and `docker-compose.yml` makes `.env`
optional. **A `docker compose up` with no `.env` runs the whole stack on secrets that are printed
in this repository.** Because all three are the same known value (or derived from it), one default
simultaneously lets an attacker:
- **forge any operator's 8-hour JWT** (they know `jwt_secret` → mint `{sub, role:"lead"}`);
- **forge a valid Commission signature** (they know `signing_key` → the HMAC "signature" is
  reproducible), defeating the *entire* authorization gate; and
- **forge the Ed25519 Seal** that clients are told they can trust offline (dev seal seed =
  `sha256("jackal-dev-seal|" + signing_key)`).

So the authorization spine, the tamper-evidence, and the "verify offline with our public key"
promise all collapse to *one* string that is public. The `dev_key: true` flag on seals is the
only guard, and it's advisory.

### 1.2 The audit chain is tamper-*evident* only to someone without database access — i.e. not the threat we care about
`backend/app/core/audit.py` / `hashing.py`: each event's `hash = sha256(prev + actor + module +
action + payload_hash + created_at)`. **There is no secret in that hash.** `verify_chain()`
recomputes exactly that formula. An attacker who can write the SQLite file (the "bad guy took
control" scenario) can delete the embarrassing events, renumber, and recompute every hash forward
— and `verify_chain` will cheerfully report `valid: true`. The append-only guarantee is enforced
**only at the ORM layer** (`before_update`/`before_delete` SQLAlchemy events), which is a guard
against *application bugs*, not against an attacker with DB or filesystem access.

The Seal (Ed25519) *could* anchor the chain to something unforgeable, but today it only signs
receipts **on demand**; nothing periodically seals the chain tip, so there's no out-of-band
anchor a client could use to detect a wholesale rewrite. "Tamper-evident audit log over every
action" is therefore true against a clumsy insider and false against a capable one.

### 1.3 Commission authorization is one credential deep — no segregation of duties
`backend/app/modules/commission/service.py`: a single `lead` account can **draft, sign,
kill-switch, and revoke** a commission with no second party (`sign_commission` sets
`signed_by = actor.id` with no check that the signer differs from the drafter). The "provable
authorization" is thus exactly as strong as one password. There is no four-eyes / dual-control,
and the signed payload (`signing.py:signing_payload`) deliberately excludes `status`,
`kill_switch_engaged`, and `revoked`, so those authorizing-state fields are **unsigned mutable
columns** — a DB-level attacker toggles the kill switch off and `signature_valid` still returns
true.

### 1.4 No token revocation, no account disable, 8-hour tokens
`core/security.py`: HS256 JWT, default TTL **480 minutes**, minted with `sub/role/iat/exp` only —
no `jti`, no `token_version`. There is **no `/logout`, no revocation list, no session table, and
no `is_active` flag on `User`.** A stolen operator token is valid for up to eight hours and
**cannot be revoked** short of rotating `JACKAL_JWT_SECRET` (which logs everyone out). A disabled
or demoted operator keeps full access until their token expires. For a tool that *simulates*
session-token theft, not being able to revoke its own sessions is a bad look.

### 1.5 No rate limiting anywhere — including on its own login
`POST /auth/login` (`api/auth.py`) has no throttle and no lockout. That's unlimited
credential-stuffing **and** a CPU-exhaustion DoS, because Argon2id verification is deliberately
expensive. A tool that ships a password-spray *simulation* is itself sprayable.

---

## 2. No multi-tenancy — a systemic IDOR across every client

`backend/app/models/user.py` has **no engagement link and there is no membership table**. Roles
are global, so *any authenticated operator is implicitly entitled to every engagement.* Every
read route is `Depends(any_user)` and fetches by raw id with no caller-entitlement check. Confirmed
cross-engagement reads/mutations include: `GET /commissions/{id}`, `GET
/targets/{id}/dossier` and `/attack-surface` (a target's **collected OSINT**),
`GET /personas/{id}`, `GET /engagements/{id}/debrief` + `report.md` + `report.pdf` (the **whole
client report**), `GET /killchain/runs/{id}`, `GET /mirage/runs/{id}` + `diff`, `GET
/tabletop/sessions/{id}`, `GET /drills/{id}`, plus mutating `persona pair/retire/lint`, `tabletop
answer`, `drill submit`. One low-value operator credential reads and edits *every client's data.*
For a platform whose entire pitch is handling sensitive engagements for regulated clients under
strict scope, **having no scope between clients inside the tool is the most embarrassing hole in
the repo.**

The authorization gate does scope *operational* actions to a commission — but on *commission
coverage of a target*, not on *which engagement the actor belongs to* — so an operator can drive
operations against another engagement's commissioned targets, too.

---

## 3. The "provably fictional" invariant is operator-controlled

CLAUDE.md §2.2 promises the Sniper targets only *provably fictional* subjects. In
`modules/sniper/service.py`, "fictional" is decided **entirely from attacker/operator-supplied
target attributes**: it requires the email-shaped contact fields to use reserved documentation
domains (`example.com`, etc.). But an operator sets `attributes_json` freely, and the realness
check only scans values that look like emails under known contact keys. So a motivated operator
targets a **real** person by putting `@example.com` in the email field while the real name, title,
employer, and LinkedIn go in free-text attributes that the check never inspects — and the plan is
built from exactly those real fields (`t.name`, `attrs["title"]`, `attrs["department"]`). The
guarantee reduces to "the email field uses a reserved domain," which the person loading the target
controls. There's no deny-list of real domains elsewhere in the record and no human attestation.
**The invariant is bypassable by the very user it's meant to constrain.**

---

## 4. Supply chain & build pipeline are unguarded

`.github/workflows/ci.yml` runs lint + tests + the Mirage regression and nothing else: **no
`pip-audit`, no `npm audit`, no SAST/CodeQL, no secret scanning (gitleaks/trufflehog), no
container scan, no SBOM, no Dependabot.** Backend dependencies float on `>=` with **no lockfile**
(`pip install -e` resolves latest-matching at build time), so a malicious or broken transitive
release lands silently in the next build. (The frontend at least has `package-lock.json` + `npm
ci`.) A product that lectures clients about the Nx `s1ngularity` supply-chain attack has an
un-audited supply chain of its own.

---

## 5. DoS & resource limits — none

No request body-size limit, no pagination caps (every list endpoint — commissions, targets,
events, runs, trainer stats — loads the entire table; `verify_chain` loads *all* events), and no
rate limiting. An authenticated user, or an unauthenticated one hitting `/auth/login`, can trivially
exhaust CPU or memory.

---

## 6. Smaller but real

- **`POST /armourer/review` is unaudited** — it renders an operational verdict on an AI-mitigation
  config with no audit trail, quietly contradicting "everything operational is audited."
- **CORS** allows credentials with wildcard methods/headers; fine with a fixed origin list, but
  one careless `JACKAL_CORS_ORIGINS=*` turns it into a credential-leak vector. No guard.
- **`decode_access_token`** sets no `options`, audience, or issuer; relies on library defaults.
- **`scripts/seed.py` prints the demo password** to stdout — fine for the offline demo, a problem
  if ever run in a shared environment.
- **Fixtures are trusted** (`JACKAL_FIXTURES_DIR` + `yaml.safe_load`), and an `lru_cache` keyed on
  mtime hot-reloads a swapped fixture without restart — so filesystem write access = control of
  attack chains and probe success-markers. (Path-traversal itself is *not* present: inputs are
  dict keys, not path segments — a point in the code's favour.)

---

## 7. Conceptual / competitive gaps (the "make it 100× better" list)

Grounded in the Phase-2 landscape research ([`ROADMAP_PHASE2.md`](ROADMAP_PHASE2.md)):

1. **Identity-attack *detection* is the real moat, and it's thin.** The product's best
   differentiator vs. GoPhish/Evilginx (capture-based, un-demoable in regulated settings) and vs.
   BAS tools (endpoint/network-centric, not human-centric) is *no-capture emulation + detection
   content* for AiTM token theft, OAuth consent, and device-code phishing. Today's Entra/KQL
   coverage is shallow relative to what Elastic/Wiz/Microsoft publish.
2. **Mirage must go indirect.** The defining 2025 AI incident (EchoLeak, CVE-2025-32711) was a
   *zero-click indirect* prompt injection via data the agent ingested. Mirage probes mostly the
   chat box; it needs RAG/email/web/tool-output/image injection channels, tool/function-call-abuse
   and excessive-agency scenarios, memory poisoning, system-prompt leakage, and MCP tool-supply
   poisoning (new MITRE ATLAS `AML.T0104/T0110`) to stay credible for the next several years.
3. **Detection output is drifting from the framework.** ATT&CK **v18** (Oct 2025) introduced
   first-class *Detection Strategies* and *Analytics*; emitted content should track that model and
   compile Sigma → KQL/SPL/ES|QL, reading the live ATT&CK/ATLAS version at build time.
4. **The audit chain should be a *product*, not a footnote** — a one-click, Ed25519-sealed,
   offline-verifiable engagement evidence bundle is exactly what regulated clients want and what
   no competitor offers. We under-ship our own best idea.
5. **Jackal doesn't threat-model itself.** For a security tool this is table stakes and a demo
   asset: see [`THREAT_MODEL.md`](THREAT_MODEL.md).

---

## 8. What's actually good (so we don't regress it)

Credit where due: the module boundaries are clean; the no-credential-capture and
no-media-generation invariants are enforced by pinned tests, not vibes; the gate's refusal reasons
are machine-readable and audited; the Seal and `verify_receipt.py` are the right *idea*; password
hashing is Argon2id with legacy-upgrade-on-login; and the whole thing runs fully offline against
synthetic data. Phase 2 hardens the spine **without** weakening any of that — every §2 invariant
test stays green.

---

## 9. Phase-2 fix map

| # | Finding | Fix | Status |
|---|---------|-----|--------|
| 1.1 | Dev-default secrets, no boot guard | Fail-closed startup validation + `JACKAL_ENV`; refuse prod boot on dev/weak secrets | **built** |
| 1.2 | Forgeable audit chain | Ed25519-**sealed, offline-verifiable audit checkpoints** anchoring the chain tip | **built** |
| 1.3 | No segregation of duties | `drafted_by` + four-eyes signer≠drafter policy | roadmap |
| 1.4 | No token revocation | `is_active` + `token_version` + `jti`, `/auth/logout`, shorter TTL | **built** |
| 1.5 | No login throttle | Per-identity failed-attempt lockout + rate limit | **built** |
| 2 | Cross-engagement IDOR | Engagement membership + per-engagement entitlement checks | **built** |
| 3 | Operator-controlled fiction gate | Scan *all* record values + dossier; reserved-domain-only; deny real domains | **built** |
| 4 | Un-audited supply chain | `pip-audit` + `npm audit` + CodeQL + gitleaks + Dependabot + backend constraints | **built** |
| 5 | No DoS limits | Request body-size limit + capped audit log (full per-endpoint pagination queued) | **built** |
| 6 | Misc (armourer audit, CORS guard, seed) | hardening pass | roadmap |
| 7 | Landscape feature gaps | Mirage indirect-injection, identity detections, evidence bundle, ATT&CK v18 | roadmap |

See each commit on `main` and [`ROADMAP_PHASE2.md`](ROADMAP_PHASE2.md) for the build-vs-queued split.
