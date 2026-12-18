# Changelog

All notable changes to Jackal. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/): the HTTP API contract in
[`docs/openapi.json`](docs/openapi.json) is the public interface, so removing or changing a path,
parameter or field there is a major version.

## [Unreleased]

### Added

- **Microsoft Sentinel rules.** The 13 Entra ID detections as scheduled analytics rules in one ARM
  template (`deploy/sentinel/`, also in the detection pack), with entity mapping, incident
  grouping and ATT&CK tactics. They deploy with `az deployment group create` or a Deploy to
  Azure button. CI checks them with arm-ttk and the Kusto KQL parser ([docs/SENTINEL.md](docs/SENTINEL.md)).
- **Live Test Fire.** `scripts/test_fire.py --workspace <id>` queries a Log Analytics workspace
  directly, with a token or an app with Log Analytics Reader. It pulls only the columns the
  detections read, from Azure's own hosts only, and reports a table the workspace never received
  as blind.
- **Scheduled readiness.** An optional Helm CronJob runs the live Test Fire hourly, records each
  run in the engagement and fails when readiness regresses. A regressed run writes a
  `testfire.regressed` audit event, so audit streaming alerts the client's SIEM.

- **Windows without make.** `scripts/jackal.ps1` runs the demo with Docker Desktop alone
  (`demo`, `demo -Postgres`, `status`, `seed`, `logs`, `down`, `reset`) and waits until the API
  reports ready.

### Changed

- **The API scales out.** The login throttle and the SSO replay cache moved from process memory
  into the database, so every replica shares them; the Helm chart now runs two API replicas.
  Throttle and replay keys are stored as SHA-256 digests.

### Fixed

- **The audit chain can't fork under concurrent writes.** Appends lock the engagement row on
  PostgreSQL, and each event's previous hash is unique per engagement, so two requests racing for
  the same chain tip can no longer both append after it (migration 0021).

## [1.0.0] - 2026-12-17

The first release meant to run a real engagement end to end: authorized, audited, proven on the
client's own logs, handed over, and closed out.

### Added

- **Release engineering.** One version across the API (`GET /health`), the UI and the release;
  the API contract snapshotted in `docs/openapi.json` and checked in CI; a tag-triggered release
  workflow that builds the images, publishes an SBOM and build provenance, and signs the images
  with Sigstore; a Helm chart for Kubernetes ([docs/DEPLOY.md](docs/DEPLOY.md)).
- **Remediation tracking.** Every finding is followed until evidence verifies it. The team owns
  and progresses findings, only the client can accept a risk (with an expiry), and only a later
  Test Fire or debrief can mark a finding verified ([docs/REMEDIATION.md](docs/REMEDIATION.md)).
- **Audit streaming.** Each engagement's audit chain is delivered in order to the client's SIEM
  over a signed webhook (JSON or CEF), at-least-once with backoff, and can be verified link by
  link on the receiving side ([docs/AUDIT_STREAMING.md](docs/AUDIT_STREAMING.md)).
- **Close-out.** Legal hold, scheduled disposal and a sealed destruction certificate. Personal
  values in the audit chain are crypto-shredded, so the chain is never edited
  ([docs/CLOSE_OUT.md](docs/CLOSE_OUT.md)).
- **Operations.** Request IDs, JSON logs, Prometheus metrics, and a readiness probe that checks
  the database and its migration level ([docs/OPERATIONS.md](docs/OPERATIONS.md)).
- **Readiness drift.** Each Test Fire is compared with the previous one, and a CI job can fail
  with `--fail-on regressed`. A Markdown report with no user names or IP addresses can go in a
  pull request or a job summary.
- **Scoped API tokens** for CI and SIEM jobs ([docs/API_TOKENS.md](docs/API_TOKENS.md)).
- **Identity:**
  - operator SSO over OpenID Connect (Entra ID, Okta, Google Workspace);
  - HttpOnly cookie sessions with signed CSRF tokens;
  - step-up through a forced re-login at the identity provider ([docs/SSO.md](docs/SSO.md)).
- **PostgreSQL** support, with the suite and the migrations tested on it in CI. Browser
  end-to-end tests also run in CI.
- **The Test Fire.** The identity detections run on the client's own exported logs:
  - supported logs: Microsoft Graph and Sentinel, the Entra portal CSV, Okta and Google
    Workspace;
  - results: readiness, false positives on a known-clean baseline, and executed Sigma
    correlation rules;
  - the detection pack exports every detection as detection-as-code ([docs/TEST_FIRE.md](docs/TEST_FIRE.md)).
- **The Courier** imports real GoPhish results through the authorization gate. An import that
  holds captured credentials is refused whole.
- **Proof of detection.** Test Fire evidence feeds the Ledger and the debrief.
- **Security hardening:**
  - a fail-closed boot guard;
  - Ed25519-sealed audit checkpoints, receipts and commission seals;
  - token revocation, a login throttle and per-engagement membership;
  - four-eyes commission signing;
  - dossier encryption at rest;
  - a signed evidence bundle that verifies offline.
- **Detection and exercise content:**
  - the Translator (Sigma to KQL, SPL, Elastic and ES|QL);
  - ATT&CK detection strategies and the Weathervane;
  - kill chains with detections: MFA fatigue, quishing, SIM swap, RMM install and SEO poisoning;
  - Mirage AI-agent probes and the Armourer;
  - SOC and callback drills;
  - tabletop exercises, including a deepfake-finance scenario.

### Changed

- Personal values that the audit chain must hold (a target's name, a simulation recipient) are
  now written encrypted under a per-engagement key.
- `GET /health` now includes the version, and the container waits on `GET /health/ready`.
- The API image runs as an unprivileged user (UID 10001) and installs against the lock file;
  the UI image takes the API address from `JACKAL_API_UPSTREAM`.

### Security

- Closed a cross-engagement IDOR on the Bianca routes (every engagement- and campaign-scoped
  route now checks membership).
- Audit-sink URLs refuse link-local and cloud-metadata addresses, and production requires HTTPS.

## [0.1.0] - 2026-11-30

The first demo: commission, recon, legend, campaign, detection mirror and debrief, run offline
against the fictional Grey Holdings engagement, with the authorization gate and the hash-chained
audit log at its core.

[Unreleased]: https://github.com/danielguillaumont/jackal/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/danielguillaumont/jackal/releases/tag/v1.0.0
