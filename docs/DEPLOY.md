# Deploying Jackal

Two supported shapes: Docker Compose for a demo or a single host, and the Helm chart for
Kubernetes. Both run the same two images.

## Releases and images

A release is a tag `vX.Y.Z` that matches `backend/app/__init__.py` and has a `CHANGELOG.md` entry.
The release workflow publishes:

- `ghcr.io/danielguillaumont/jackal-backend:X.Y.Z` and `…/jackal-frontend:X.Y.Z`, each with an
  SBOM and SLSA build provenance attached, and signed keyless with Sigstore;
- a GitHub release with the changelog section, the Helm chart, the detection pack, the API
  contract (`openapi.json`) and SPDX SBOMs.

Verify an image before you run it:

```bash
cosign verify ghcr.io/danielguillaumont/jackal-backend:1.0.0 \
  --certificate-identity-regexp '^https://github.com/danielguillaumont/jackal/.github/workflows/release.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/danielguillaumont/jackal-backend:1.0.0 --repo danielguillaumont/jackal
```

The API contract in `docs/openapi.json` is checked on every CI run. Removing or changing a path,
parameter or field is a major version.

## Kubernetes (Helm)

Production needs PostgreSQL and real secrets. Create the Secret first:

```bash
kubectl create secret generic jackal-secrets \
  --from-literal=JACKAL_DATABASE_URL='postgresql+psycopg://jackal:…@db.internal:5432/jackal' \
  --from-literal=JACKAL_JWT_SECRET="$(openssl rand -base64 48)" \
  --from-literal=JACKAL_SIGNING_KEY="$(openssl rand -base64 48)" \
  --from-literal=JACKAL_METRICS_TOKEN="$(openssl rand -hex 32)"
```

Then install with your values (SSO, hostname, disposal schedule):

```yaml
# values.prod.yaml
image: { tag: "1.0.0@sha256:…" }      # pin the digest you verified
env:
  JACKAL_ENV: prod
  JACKAL_LOCAL_LOGIN: "false"
  JACKAL_OIDC_ISSUER: https://login.microsoftonline.com/<tenant>/v2.0
  JACKAL_OIDC_CLIENT_ID: <app id>
  JACKAL_CORS_ORIGINS: https://jackal.example.com
ingress: { enabled: true, className: nginx, host: jackal.example.com }
disposal: { enabled: true, actorEmail: lead@example.com }
metrics: { serviceMonitor: { enabled: true } }
```

```bash
helm install jackal jackal-1.0.0.tgz -f values.prod.yaml
```

What the chart does:

- **Migrations as a hook.** `alembic upgrade head` runs once as a pre-install / pre-upgrade Job.
  If it fails, the release fails and the old pods keep serving.
- **Probes.**
  - Liveness checks `/health`.
  - Readiness checks `/health/ready`, so a pod takes traffic only when the database is at its
    schema.
  - A startup probe gives the API time to boot.
  - The boot guard refuses to start in prod with a default or weak secret.
- **Hardening.**
  - The API and the workers run as UID 10001, non-root, on a read-only root filesystem.
  - They have no capabilities and no privilege escalation, under the `RuntimeDefault` seccomp
    profile.
- **Workers.**
  - One audit-stream Deployment runs. It is a single replica because delivery is ordered per
    sink.
  - A nightly disposal CronJob runs under the lead you name.
  - An optional hourly readiness CronJob pulls the client's Log Analytics workspace and records
    a Test Fire run. It fails, and audits the regression for the SIEM stream, when a detection
    loses readiness ([guide](TEST_FIRE.md#scheduled-readiness-on-kubernetes)).
- **Metrics.** An optional ServiceMonitor scrapes `/metrics` with `JACKAL_METRICS_TOKEN`.

The API runs as two replicas by default, and you can run more. Everything they must agree on
lives in PostgreSQL:

- **Login throttle.** Failed sign-ins count against the identity whichever replica took them, so
  spreading guesses across replicas gains nothing. Rows hold a SHA-256 digest, not the email.
- **SSO replay cache.** An ID token signs someone in once across all replicas, not once per
  replica.
- **Audit chain.** Each append locks the engagement's row, so concurrent writers take turns, and a
  unique index on each event's previous hash makes a forked chain impossible even if a lock were
  skipped.

Per-process state that remains is harmless to share-nothing scaling: Prometheus metrics (sum
across pods) and the cached IdP signing keys. Rate-limit by source address at the ingress, which
sees the real client address. SQLite is for the single-container demo only.

CI runs `make chart-check`, which lints the chart and validates every rendered manifest against
the Kubernetes schemas.

## Docker Compose

`make demo` (SQLite) or `make demo-postgres`. Add `--profile stream` for the audit-stream worker.
The API image now runs as UID 10001. If you upgrade a demo whose `jackal-data` volume was
created by an older image, reset it with `make reset`.
