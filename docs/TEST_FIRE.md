# The Test Fire: run Jackal's identity detections on your own logs

The Test Fire answers two questions about a real tenant: **would our identity detections catch the
attacks that breach M365, Okta and Google Workspace tenants today**, and **are we even collecting
the logs they need?** It reads exports you already have, runs every identity detection on them,
and reports what fires, with the evidence rows, plus a readiness grade per detection:

| Grade | Meaning |
| --- | --- |
| **ready** | every table and field the detection reads is in the export |
| **degraded** | the table is there but a field the logic reads is in no row; the detection is not evaluated, because its "hits" would only be artefacts of the missing field |
| **blind** | a required table is missing: nothing in these logs could ever trip it |

Raw logs are processed in memory and never stored. A run inside an engagement keeps only the
input's SHA-256, the time span and per-detection counts, and is written to the audit chain.

## 1. Export the logs

Use a week or more; the correlation detections (spray, fatigue, reset-then-sign-in, SIM swap)
need the surrounding events.

**Microsoft Entra ID**, any of:

- *Admin center:* Monitoring & health → Sign-in logs → Download (JSON or CSV), once for
  **interactive** and once for **non-interactive** sign-ins; Audit logs → Download. The
  interactive CSV alone leaves 8 of the 13 detections blind, which is itself the finding.
- *Microsoft Graph:* `auditLogs/signIns`, `auditLogs/directoryAudits` and
  `identityProtection/riskDetections` (permissions `AuditLog.Read.All`,
  `IdentityRiskEvent.Read.All`). Non-interactive sign-ins and `sessionId` come from the beta
  `signIns` endpoint. Save each page's JSON as is.
- *Sentinel / Log Analytics:* query and export as CSV or JSON, keeping the `Type` column:
  `union SigninLogs, AADNonInteractiveUserSignInLogs, AuditLogs, AADUserRiskEvents | where TimeGenerated > ago(7d)`

**Okta:** the System Log API (`/api/v1/logs`, scope `okta.logs.read`), saved as a JSON array or
NDJSON. Okta has no Entra-style risk-event stream, so the anomalous-token detection is blind.

**Google Workspace:** Admin SDK Reports `activities.list` with `userKey=all` for the `login`,
`admin`, `user_accounts` and `token` applications. Google's login log has no non-interactive
session stream, device id or device-code flag, so those detections come back blind or degraded.

## 2. Run it

From the command line (no server, no network):

```bash
python scripts/test_fire.py signins.json noninteractive.json audits.json risk.json
python scripts/test_fire.py okta-logs.json --spray-users 20 --trusted 10.0.0.0/8
python scripts/test_fire.py clean-week.json --baseline   # every fire is a false positive
python scripts/test_fire.py export.json --json > report.json
```

Or in the UI: **Bianca → The Test Fire**, pick one or more files. The sample buttons run the
same story for the fictional Grey Holdings tenant in each format.

Tuning, per run: `--spray-users` / `--spray-window`, `--fatigue-prompts` / `--fatigue-window`,
`--hosting-asns` (your VPS / hosting ASN watchlist; without it the hosting-ASN detection is
degraded) and `--trusted` (CIDRs whose hits are suppressed and counted separately).

## 3. Turn it into evidence

Inside an engagement, **Record as evidence in the Ledger** maps the run onto ATT&CK techniques:
a detection that fired → *logged* (upgrade to *alerted* if your SIEM raised it); every detection
for the technique blind → *missed*. The Debrief then reports the run as **Telemetry proof**, with
findings for blind detections and for hits on real logs, and the remediation for each.

## 4. Gate it in CI

The CLI exits 1 when `--fail-on blind | degraded | firing` is met, so a log-pipeline change that
drops a table fails a build instead of silently blinding a detection. A scheduled job in your own
repository, with the export step written for your tenant:

```yaml
name: detection-readiness
on:
  schedule: [{ cron: "0 6 * * 1" }]   # Mondays
  workflow_dispatch:
jobs:
  test-fire:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { repository: danielguillaumont/jackal }
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install -e backend -c backend/constraints.txt
      - name: Export last week's logs
        run: ./export-logs.sh out/   # your script: Graph, Log Analytics, Okta or Google
        env: { TENANT_CREDENTIALS: "${{ secrets.TENANT_CREDENTIALS }}" }
      - name: Test Fire
        run: >
          python scripts/test_fire.py out/*.json --hosting-asns "$HOSTING_ASNS" --fail-on blind
          --json --markdown "$GITHUB_STEP_SUMMARY" > report.json
        env: { HOSTING_ASNS: "${{ vars.HOSTING_ASNS }}" }
      - uses: actions/upload-artifact@v4
        if: always()
        with: { name: test-fire-report, path: report.json, retention-days: 7 }
```

`--markdown` appends a readiness table to the job summary (or any file, such as a pull-request
comment body posted with `gh pr comment --body-file`). It holds counts, readiness and missing
fields only, never a user name or IP address from the logs, so it is safe where the JSON report
is not.

Keep the report artifact's retention short: it contains user names and IP addresses from your
logs. Jackal's own CI runs the same gate on its sample exports (`make readiness`).

To keep each weekly run in the engagement as well (it feeds the debrief's proof of detection and
the readiness drift report), add `--upload <api url> --engagement <id>` and give the job a
scoped API token with `testfire:write` in `JACKAL_API_TOKEN` ([API tokens](API_TOKENS.md)). Only
the run's summary is stored; the logs are not.

### Readiness drift

Every uploaded run is compared with the previous run of the same log sources. The Test Fire view,
`GET /bianca/engagements/{id}/test-fire/drift` and the debrief all report what changed: a
detection that went from *ready* to *degraded* or *blind* (with the fields that disappeared), one
that recovered, one that started firing more than twice as often on the baseline, and a drop of
more than half in events per day. Add `--fail-on regressed` to the uploading job to fail the build
the week a log-pipeline change quietly removes a field a detection needs, even if no detection
is fully blind yet.

A run that regresses also writes a `testfire.regressed` audit event. It carries detection ids
and verdicts only, no users or IPs. If the engagement streams its audit chain to the client's
SIEM ([audit streaming](AUDIT_STREAMING.md)), the SOC gets an alert on the run that lost
readiness, without anyone reading a CI log.

### Pull straight from the workspace

Exports are fine for one exercise. To check every hour, let the Test Fire query the Log Analytics
workspace behind Sentinel itself:

```bash
JACKAL_LA_TOKEN=$(az account get-access-token --resource https://api.loganalytics.io \
  --query accessToken -o tsv) \
python scripts/test_fire.py --workspace <workspace id> --days 1 --fail-on blind
```

For an unattended job, use an app registration with the **Log Analytics Reader** role instead.
Set `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_CLIENT_SECRET`, and add `--cloud usgov` or
`--cloud china` for those clouds.

- **What it pulls.** It queries `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AuditLogs` and
  `AADUserRiskEvents` for the window. It keeps only the columns the detections, the readiness
  checks and the evidence rows read. A test pins that this projection gives the same verdicts as
  the full events.
- **Missing tables.** A table the workspace has never received is reported as missing, and its
  detections as blind. That is the finding, so the run doesn't fail on it.
- **Where requests go.** The credentials are sent only to that cloud's Log Analytics API and
  token endpoint. They stay in the job: Jackal's server never holds Azure credentials.

### Scheduled readiness on Kubernetes

The Helm chart can run the pull as a CronJob that uploads each run and fails when readiness
regresses:

```yaml
readiness:
  enabled: true
  schedule: "23 * * * *"
  workspaceId: <workspace id>
  engagementId: 3
  existingSecret: jackal-readiness
```

The `jackal-readiness` Secret holds `JACKAL_API_TOKEN` (scopes `testfire:write`, `testfire:read`)
and the Azure credentials above. The job gets only that Secret, not the API's.

## 5. Ship the detections

`python scripts/export_sigma.py out/detections` (or **Download the detection pack** in Bianca)
writes every Sigma rule, its KQL / SPL / Lucene / ES|QL translation, the production KQL for each
identity detection, regression test events and a SHA-256 manifest: ready to commit to a
detection-as-code repository and convert with sigma-cli.
