# Jackal — Threat Model (with emphasis on *Jackal itself* being the target)

*A security tool is a high-value target: it holds OSINT on people, encodes who is authorized to
attack whom, and — if subverted — becomes a turnkey attack console with a built-in alibi (a
"valid" authorization and a "clean" audit log). This document models Jackal as the asset under
attack and states the controls that make a compromise hard, loud, and survivable.*

Companion docs: [`SECURITY_REVIEW.md`](SECURITY_REVIEW.md) (the holes), [`ROADMAP_PHASE2.md`](ROADMAP_PHASE2.md) (what's next).

---

## 1. What we are protecting (assets)

| Asset | Why an attacker wants it |
|---|---|
| **The signing/JWT/seal keys** | Forge authorization, forge operator identity, forge tamper-evidence — the master keys to everything below. |
| **Commissions** (the authorization grants) | Authorize an attack against a real target and have Jackal treat it as legitimate. |
| **Dossiers** (collected OSINT on targets) | Directly sensitive personal data; also a ready-made target package. |
| **The audit log** | Rewrite history to hide actions, or fabricate "evidence" that an unauthorized action was authorized. |
| **Operator accounts / sessions** | Lateral movement inside Jackal; impersonation; everything an operator can do. |
| **Pretext / campaign content & personas** | Repurpose Jackal's craft for a real, unauthorized attack. |
| **Jackal's own AI features** (Mirage judge, operator assist) | Prompt-inject *Jackal* into exfiltrating data or misusing operator tools. |

## 2. Who the attackers are

1. **External unauthenticated** — internet or network access to the API/UI.
2. **Malicious or compromised operator** — a valid low-privilege (`operator`) credential or a
   stolen token. *Primary threat.*
3. **Malicious lead** — a valid high-privilege credential abusing segregation-of-duties gaps.
4. **Host/DB-level attacker** — can read/write the database file, environment, or fixtures (e.g.
   via a container escape, a stolen backup, or a supply-chain foothold). *The "bad guy took
   control" case Daniel asked about.*
5. **Supply-chain attacker** — poisons a dependency, a fixture, or an MCP tool Jackal consumes.
6. **Prompt-injection attacker** — feeds malicious data into Jackal's own LLM-driven features.

## 3. Trust boundaries

```
 Internet ──► [CORS] ──► FastAPI API ──► [JWT auth] ──► [RBAC] ──► [Engagement membership]
                                              │              │              │
                                              ▼              ▼              ▼
                                   [Authorization Gate: Commission + scope + window + kill-switch]
                                              │
                                              ▼
                                   Operation ──► [Hash-chained + Ed25519-sealed Audit]
                                              │
            Host/DB boundary ──────────────── ▼ ──────────────── SQLite + fixtures + ENV secrets
```

Everything above the Host/DB line is enforced in-process. Everything an attacker gains **below**
that line (asset #1 keys, DB write) historically defeated the in-process controls — which is why
Phase 2 adds an **offline, key-anchored** control (sealed checkpoints) that survives a DB rewrite.

---

## 4. STRIDE, per the assets above

### Spoofing
- *Threat:* forge an operator JWT or a Commission signature.
- *Pre-Phase-2 reality:* trivial, because `jwt_secret` and `signing_key` shipped as public
  dev defaults with no boot guard (SECURITY_REVIEW §1.1).
- *Controls:* **fail-closed boot validation** refuses to start in `JACKAL_ENV=prod` (or staging)
  when any secret is unset, a known dev default, or too short/low-entropy (**built**). Per-request
  identity re-reads the live `User` row, so a token can't assert a role the DB doesn't grant.
  **Operator SSO (built):** OIDC ID tokens verified against the IdP's JWKS (asymmetric
  algorithms only, `iss`/`aud`/`azp`/`exp`/`nbf`, nonce-bound, accepted once and only within
  10 minutes of issue), optional `amr` MFA check, IdP-authoritative roles with least privilege on
  conflict and token revocation on downgrade. Production with SSO must disable local passwords
  (boot-enforced).

### Tampering
- *Threat:* rewrite the audit log, flip an unsigned authorizing field, swap a fixture.
- *Controls:* append-only ORM guard (bug-level); hash chain (casual-edit-evident);
  **Ed25519-sealed audit checkpoints** that anchor the chain tip to a key a DB attacker doesn't
  hold — a wholesale rewrite can no longer produce a checkpoint that verifies against Jackal's
  public key, so the client detects it **offline** (**built**). *Roadmap:* include
  `status`/`kill_switch`/`revoked` in the signed commission payload; sign fixtures or pin their
  hashes.

### Repudiation
- *Threat:* "I never authorized that," or "Jackal shows it was authorized" when it wasn't.
- *Controls:* every operational action and every refusal is audited with actor, target, channel,
  and reason; checkpoints make the record provable to a third party. *Roadmap:* four-eyes on
  commission signing so a single credential can't both request and grant authorization; a signed,
  exportable **engagement evidence bundle**.

### Information disclosure
- *Threat:* read another client's dossiers/reports; leak secrets in logs.
- *Controls:* **engagement membership + per-engagement entitlement** closes the cross-client IDOR
  (**built**). Passwords are Argon2id and are never logged/audited (pinned test). *Roadmap:*
  field-level encryption of dossier PII at rest; scrub `seed.py` stdout.

### Denial of service
- *Threat:* exhaust CPU (Argon2id on `/auth/login`) or memory (unbounded list/verify).
- *Controls:* **pagination caps + request body-size limit** (**built**) and **login
  rate-limit/lockout** (**built**). *Roadmap:* per-token global rate limiting at the edge.

### Elevation of privilege
- *Threat:* operator → lead; stale token keeps access after demotion/disable.
- *Controls:* role re-read from DB per request; **`is_active` + `token_version` + `jti`** give
  instant revocation and account disable, and shorter token TTL shrinks the stolen-token window
  (**built**). Step-up auth for revoke and account-disable (**built**).
- *Threat:* script injected into the UI (XSS, a compromised dependency) reads the session token
  and replays it from elsewhere.
- *Controls:* the web UI's session is an **HttpOnly, SameSite=Strict cookie** (`Secure` and
  `__Host-` prefixed in production) that page script cannot read; sign-in responses for the UI
  carry no token. Cookie-authenticated unsafe requests need a **signed double-submit CSRF token**
  (HMAC of the session's `jti`), so another site can't ride the cookie. API clients keep bearer
  tokens, which can't be sent cross-site (**built**, `app/core/session_cookie.py`).

---

## 5. Abuse cases specific to a security tool

- **"Turnkey attack console."** If subverted, Jackal could run a *real* attack under a forged
  authorization. Mitigation: the gate is fail-closed (no commission ⇒ refuse), the Seal/boot guard
  make forged authorizations and secrets non-trivial, and the no-credential-capture /
  no-media-generation / fictional-persona invariants are enforced by pinned tests, so even a
  compromised instance cannot *capture* credentials or *clone* a real person without changing
  code that CI rejects.
- **"Clean alibi."** A compromised instance that rewrites its own log is defeated by the external
  anchor (sealed checkpoints the client holds).
- **"Prompt-inject Jackal."** Jackal's own AI-driven features (the Mirage trace-judge, operator
  assist) are themselves attackable (OWASP LLM01/LLM06). Controls: those features default to a
  deterministic mock; any real local model is loopback-only, proxy-ignored, and runs with **no**
  operator credentials and **no** outbound tool access. *Roadmap:* treat Jackal's agents as
  in-scope for our own Mirage probes in CI.
- **"Repurpose the craft."** Personas and pretexts are fictional-only and gated; exporting them
  for a real target still requires a covering commission for that target.

---

## 6. Residual risk & assumptions

- **Deployment is trusted to set real secrets and run behind TLS + SSO/MFA in production.** The
  boot guard enforces the first; the rest is deployment responsibility and documented in
  [`SECURITY.md`](SECURITY.md).
- **A full host compromise with the live seal key** can still forge checkpoints. Mitigation path:
  keep the seal key in an HSM/KMS, publish checkpoints to an external witness (transparency-log
  style). Tracked in the roadmap, not yet built.
- **SQLite** is the demo datastore; production should use a hardened RDBMS with least-privilege DB
  credentials and encrypted backups.

## 7. How we keep it honest

Every control above that is marked **built** has a test in `backend/tests/`, and the §2 safety
invariants have pinned tests that CI will not let regress. New operational surfaces must pass the
gate+audit invariant (`test_invariants.py`) to merge. This document is updated as items move from
*roadmap* to *built*.
