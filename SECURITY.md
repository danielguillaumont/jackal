# Security Policy

Jackal is an offensive-security tool for **authorized engagements only**. It is built to be safe
to demo in front of regulated clients: it never captures credentials, never clones a real person,
and never touches a real tenant. This file covers deploying it safely and reporting issues. For
the deeper analysis see [`SECURITY_REVIEW.md`](SECURITY_REVIEW.md), [`THREAT_MODEL.md`](THREAT_MODEL.md),
and [`ROADMAP_PHASE2.md`](ROADMAP_PHASE2.md).

## Reporting a vulnerability

Please open a private report via GitHub Security Advisories on this repository, or email the
maintainer. Do not file public issues for security reports. We aim to acknowledge within a few
business days.

## Deploying Jackal safely (production checklist)

Jackal defaults are tuned for a fully **offline demo**. Before any non-demo use:

1. **Set real secrets** (the boot guard refuses to start in `JACKAL_ENV=prod`/`staging` otherwise):
   - `JACKAL_JWT_SECRET` — ≥ 32 random bytes, unique per deployment.
   - `JACKAL_SIGNING_KEY` — ≥ 32 random bytes, unique, **different** from the JWT secret.
   - `JACKAL_SEAL_KEY` — base64 of a 32-byte Ed25519 seed (`python -c "import os,base64;
     print(base64.b64encode(os.urandom(32)).decode())"`). Without it, seals are marked
     `dev_key: true` and must not be trusted.
   Generate secrets with a CSPRNG; never reuse the published dev defaults.
2. **Set `JACKAL_ENV=prod`.** This makes the startup validation fail-closed: the app will not boot
   on a missing, dev-default, or low-entropy secret.
3. **Sign operators in through your IdP (OIDC) and turn local passwords off.** Set the
   `JACKAL_OIDC_*` variables and `JACKAL_LOCAL_LOGIN=off` (see [docs/SSO.md](docs/SSO.md)); the
   boot guard refuses a production deployment that has SSO but leaves `/auth/login` open.
   Enforce MFA in the IdP, and optionally in Jackal with `JACKAL_OIDC_REQUIRE_MFA=on`.
4. **Terminate TLS** at a reverse proxy and restrict `JACKAL_CORS_ORIGINS` to the exact UI origin
   — never `*`. Serve the UI and API from one origin: the UI's session is a `__Host-` cookie,
   `Secure` and `SameSite=Strict` in production (`JACKAL_COOKIE_SECURE` overrides).
5. **Use PostgreSQL**, not the demo SQLite (`pip install "jackal[postgres]"`,
   `JACKAL_DATABASE_URL=postgresql+psycopg://...`, see `docker-compose.postgres.yml`), with
   least-privilege DB credentials and encrypted, access-controlled backups. The database is a sensitive asset (it holds dossiers and the keys'
   blast radius).
6. **Protect and rotate the seal key** (KMS/HSM recommended) and **export sealed audit checkpoints
   out-of-band** so a later database rewrite is detectable offline with `scripts/verify_receipt.py`
   and Jackal's public key (`GET /seal/public-key`).
7. **Keep dependencies patched.** CI runs `pip-audit` and `npm audit`; review Dependabot PRs.
8. **Run only against the fictional target set** unless a signed Commission covers each real
   target, channel, and time window. The authorization gate is fail-closed by design — keep it so.

## The safety invariants (never regress these)

Enforced by pinned tests in `backend/tests/` that CI will not let break:

- **No credential capture.** No route accepts or persists a submitted secret (the sole exemption is
  `POST /auth/login`, pinned); no landing/training page contains an input.
- **No real-person cloning.** The deepfake module is detection/training only, over bundled
  synthetic media.
- **Fictional personas only.** The Legend and Sniper build invented identities; the fiction gate is
  enforced against the whole target record.
- **Mandatory authorization gate.** Every operational action passes the Commission gate or is
  refused (and the refusal is audited).
- **Everything operational is audited** on a hash-chained, Ed25519-checkpoint-anchored log.

## Supported versions

Jackal is pre-1.0; security fixes land on `main`.
