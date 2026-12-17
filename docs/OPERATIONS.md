# Running Jackal in production

What a platform team needs to run the API: probes, logs, metrics, and how to trace one request
from a user's screen to the log line and the audit chain.

## Probes

| Endpoint | Answers | Use it for |
|---|---|---|
| `GET /health` | `200` while the process serves requests. Touches nothing else. | Liveness. A slow database never gets a healthy API restarted. |
| `GET /health/ready` | `200` when the database answers **and** is migrated to exactly the revision this build ships; `503` with the failing check otherwise. | Readiness, and the compose healthcheck. Catches a deploy that rolled the image forward but skipped `alembic upgrade head`. |

```json
{"status": "not_ready", "checks": [
  {"name": "database", "ok": true, "detail": "reachable", "ms": 0.4},
  {"name": "schema", "ok": false, "detail": "at 0016, expected 0017", "ms": 1.1}]}
```

Kubernetes:

```yaml
livenessProbe:  { httpGet: { path: /health, port: 8000 }, periodSeconds: 10 }
readinessProbe: { httpGet: { path: /health/ready, port: 8000 }, periodSeconds: 5 }
```

## Request IDs

Every response carries `X-Request-ID`. A plain id sent by a load balancer or gateway
(`[A-Za-z0-9._-]`, up to 64 characters) is kept so the trace joins up; anything else is replaced
with a fresh one, so a caller cannot inject into log lines. The browser can read the header
(CORS exposes it), and the UI shows it on a server error as "reference …", so a user's
screenshot is enough to find the request in the logs.

## Logs

`JACKAL_LOG_FORMAT=json` (the default in staging and prod) writes one JSON object per line to
stdout, ready for Loki, Elastic or CloudWatch:

```json
{"ts": "2026-12-17T21:04:11.392Z", "level": "info", "logger": "jackal.access", "msg": "request",
 "request_id": "9f1c…", "method": "POST", "route": "/targets/{target_id}/collect",
 "status": 403, "duration_ms": 8.7}
```

- Requests are logged by **route template**, never the raw path, and **never with the query
  string**: an SSO callback carries an authorization code, and ids in paths are engagement
  data. Bodies, tokens and passwords are never logged; tests pin all of this.
- Probe and scrape requests are counted but not logged.
- Refused sign-ins and refused API tokens log `auth refused` with a machine-readable reason.
- The container runs uvicorn with `--no-access-log`, so each request is logged once.

The audit chain is still the record of what operators did; logs are for running the service.
A gate refusal is in both, and the request id ties them together by time.

## Metrics

`GET /metrics` serves the Prometheus text format. Set `JACKAL_METRICS_TOKEN` (32+ random
characters; a weak one is a boot error in prod) and have the scraper send it as a bearer token.
With no token the endpoint is open in dev and returns `404` in staging and prod. Through the
bundled nginx it is at `/api/metrics`.

```yaml
scrape_configs:
  - job_name: jackal
    metrics_path: /metrics
    authorization: { credentials_file: /etc/prometheus/jackal-token }
    static_configs: [{ targets: ["jackal-api:8000"] }]
```

| Metric | Type | Labels |
|---|---|---|
| `jackal_http_requests_total` | counter | `method`, `route` (template, or `unmatched`), `status` |
| `jackal_http_request_duration_seconds` | histogram | `method`, `route` |
| `jackal_gate_refusals_total` | counter | `reason` (`out_of_scope_target`, `kill_switch`, …) |
| `jackal_audit_events_total` | counter | `module` |
| `jackal_auth_failures_total` | counter | `reason` (`invalid_credentials`, `login_throttled`, `sso_*`, `api_token_*`) |
| `jackal_audit_stream_failures_total` | counter | `sink` |
| `jackal_process_start_time_seconds` | gauge | |

Metrics are per process; with several workers, let Prometheus sum across instances.

Alerts worth having on day one:

```yaml
groups:
  - name: jackal
    rules:
      - alert: JackalServerErrors
        expr: sum(rate(jackal_http_requests_total{status=~"5.."}[5m])) > 0.1
        for: 5m
      - alert: JackalGateRefusalBurst      # an operator repeatedly hitting the scope edge
        expr: sum by (reason) (increase(jackal_gate_refusals_total[15m])) > 10
      - alert: JackalApiTokenRefusals      # a CI job's token expired, or someone is guessing
        expr: sum(increase(jackal_auth_failures_total{reason=~"api_token_.*"}[1h])) > 5
      - alert: JackalSlowRequests
        expr: histogram_quantile(0.95, sum by (le) (rate(jackal_http_request_duration_seconds_bucket[10m]))) > 2
        for: 10m
```

## Settings

| Variable | Default | |
|---|---|---|
| `JACKAL_LOG_FORMAT` | `json` in staging/prod, `text` in dev | `json` or `text` |
| `JACKAL_LOG_LEVEL` | `INFO` | |
| `JACKAL_METRICS_TOKEN` | unset | bearer token for `/metrics` |
