"""The Test Fire from the command line: run Jackal's identity detections on exported logs.

Runs locally: no server, no database, no network. Point it at exports from your own tenant:

    python scripts/test_fire.py signins.json audits.json risk.json
    python scripts/test_fire.py signins.csv --spray-users 20 --trusted 10.0.0.0/8,192.0.2.10/32
    python scripts/test_fire.py clean-week.json --baseline          # every fire is a false positive
    python scripts/test_fire.py export.json --json > report.json    # machine-readable
    python scripts/test_fire.py export.json --fail-on blind   # CI: fail if a detection is blind

Optionally record the run in a Jackal engagement too, so it feeds the debrief and the readiness
drift report. Use a scoped API token (scope testfire:write) from the environment, never an argument:

    JACKAL_API_TOKEN=jkl_... python scripts/test_fire.py export.json \
        --upload https://jackal.example/api --engagement 3 --label "weekly CI"

With --upload, `--fail-on regressed` fails the job when readiness drifted since the previous run
of the same export type: a detection lost readiness, dropped out, or log volume halved (the token
also needs testfire:read).

Accepted: Microsoft Graph JSON (signIns, directoryAudits, riskDetections), Log Analytics / Sentinel
JSON, NDJSON or CSV, the Entra admin center sign-in CSV download, the Okta System Log
(/api/v1/logs) and Google Workspace Admin SDK Reports (login, admin, user_accounts, token).

Or pull straight from a Log Analytics workspace (Microsoft Sentinel) instead of files, for a
scheduled check. Credentials come from the environment: a token in JACKAL_LA_TOKEN (for example
`az account get-access-token --resource https://api.loganalytics.io --query accessToken -o tsv`),
or an app with Log Analytics Reader via AZURE_TENANT_ID, AZURE_CLIENT_ID and AZURE_CLIENT_SECRET.
Only the columns the detections read are pulled (see docs/TEST_FIRE.md):

    python scripts/test_fire.py --workspace <workspace id> --days 7 --fail-on blind

For a pull request or a CI job summary, add a Markdown report. It holds counts, readiness and
missing fields only, never a user name or IP address from the logs, so it is safe to post:

    python scripts/test_fire.py export.json --markdown "$GITHUB_STEP_SUMMARY"

Exit codes: 0 ok · 1 --fail-on condition met · 2 the input could not be read · 3 the upload failed.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from app.connectors import log_analytics  # noqa: E402
from app.modules.bianca import testfire  # noqa: E402

MARK = {"ready": "READY   ", "degraded": "DEGRADED", "blind": "BLIND   "}


def _csv(raw: str) -> list[str]:
    return [x.strip() for x in raw.split(",") if x.strip()]


def _bundle(paths: list[Path]) -> bytes:
    if len(paths) == 1:
        return paths[0].read_bytes()
    exports: list[object] = []
    for p in paths:
        text = p.read_text(encoding="utf-8-sig")
        try:
            exports.append(json.loads(text))
        except ValueError:
            exports.append(text)  # CSV or NDJSON: parsed as text
    return json.dumps({"exports": exports}).encode()


def _pull(args: argparse.Namespace) -> bytes:
    """Pull the workspace's identity tables with credentials from the environment."""
    token = os.environ.get("JACKAL_LA_TOKEN", "")
    if not token:
        tenant, client, secret = (
            os.environ.get(k, "")
            for k in ("AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET")
        )
        if not (tenant and client and secret):
            raise ValueError(
                "--workspace needs JACKAL_LA_TOKEN, or AZURE_TENANT_ID, AZURE_CLIENT_ID and "
                "AZURE_CLIENT_SECRET for an app with Log Analytics Reader"
            )
        token = log_analytics.client_credentials_token(tenant, client, secret, args.cloud)
    pulled = log_analytics.pull(args.workspace, token, days=args.days, cloud=args.cloud)
    counts = ", ".join(f"{t} {n}" for t, n in pulled.per_table.items())
    print(f"pulled {len(pulled.rows)} events over {args.days} days: {counts}", file=sys.stderr)
    for t in pulled.missing_tables:
        print(f"  {t}: not in this workspace (its data connector isn't sending)", file=sys.stderr)
    return log_analytics.to_export(pulled)


def upload(
    base_url: str,
    engagement: int,
    body: bytes,
    params: dict[str, str],
    token: str,
    allow_http: bool = False,
) -> dict[str, object]:
    """Record the run in Jackal: the server re-runs the detections on the same bytes."""
    if not base_url.startswith(("https://", "http://127.0.0.1", "http://localhost")) and not (
        allow_http and base_url.startswith("http://")
    ):
        raise ValueError(
            "--upload must be https:// (or loopback; --allow-http for an in-cluster service)"
        )
    query = urllib.parse.urlencode({k: v for k, v in params.items() if v not in ("", None)})
    url = f"{base_url.rstrip('/')}/bianca/engagements/{engagement}/test-fire?{query}"
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/octet-stream",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310 (scheme checked)
            result: dict[str, object] = json.loads(resp.read())
            return result
    except urllib.error.HTTPError as exc:
        detail = exc.read(2000).decode("utf-8", "replace")
        raise RuntimeError(f"upload refused ({exc.code}): {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"upload failed: {exc.reason}") from exc


def fetch_drift(base_url: str, engagement: int, token: str) -> dict[str, object]:
    url = f"{base_url.rstrip('/')}/bianca/engagements/{engagement}/test-fire/drift"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310 (scheme checked)
            result: dict[str, object] = json.loads(resp.read())
            return result
    except urllib.error.HTTPError as exc:
        detail = exc.read(2000).decode("utf-8", "replace")
        raise RuntimeError(f"drift refused ({exc.code}): {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"drift failed: {exc.reason}") from exc


def render(report: testfire.TestFireReport) -> str:
    out = [
        f"Test Fire — {report.events} events from {', '.join(report.formats)}"
        f" (sha256 {report.input_sha256[:12]}…, {report.skipped_rows} rows skipped)",
        "Tables: "
        + ", ".join(f"{t.table} {t.rows}" for t in report.tables)
        + (f" · span {report.span_days} days" if report.span_days else ""),
        "Readiness: "
        + " · ".join(f"{k} {report.summary[k]}" for k in ("ready", "degraded", "blind"))
        + f" · firing {report.summary['firing']}",
        "",
    ]
    for d in report.detections:
        line = f"[{MARK[d.readiness]}] {d.id:<24} "
        if d.fired_rows:
            line += f"FIRED {d.fired_rows} rows · {len(d.users)} users · {len(d.ips)} IPs"
            if d.false_positives_per_day is not None:
                line += f" · {d.false_positives_per_day} FP/day"
        else:
            line += "quiet"
        if d.sigma_agrees is not None:
            line += " · sigma " + ("agrees" if d.sigma_agrees else f"DIFFERS ({d.sigma_rows} rows)")
        if d.suppressed_rows:
            line += f" ({d.suppressed_rows} suppressed by trusted networks)"
        out.append(line)
        for m in d.missing:
            out.append(f"      missing: {m}")
        for p in d.partial:
            out.append(f"      partial: {p}")
        for e in d.evidence[:3]:
            out.append(f"      {e.time}  {e.user or '-'}  {e.ip or '-'}  {e.detail}")
    return "\n".join(out)


READINESS_ICON = {"ready": "✅", "degraded": "⚠️", "blind": "❌"}


def _cell(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_markdown(report: testfire.TestFireReport, drift: dict[str, object] | None = None) -> str:
    """A report safe for a PR comment: counts, readiness and missing fields, never evidence."""
    s = report.summary
    verdict = (
        "❌ blind detections"
        if s["blind"]
        else "⚠️ degraded detections" if s["degraded"] else "✅ every detection ready"
    )
    out = [
        f"### Detection readiness: {verdict}",
        "",
        f"{report.events} events from {', '.join(report.formats)}"
        + (f" over {report.span_days} days" if report.span_days else "")
        + f" · input sha256 `{report.input_sha256[:12]}`"
        + (" · baseline (known-clean) window" if report.baseline else ""),
        "",
        f"**{s['ready']}** ready · **{s['degraded']}** degraded · **{s['blind']}** blind"
        f" · **{s['firing']}** firing",
        "",
        "| Detection | Readiness | Fired rows | Users | FP/day | Missing |",
        "|---|---|--:|--:|--:|---|",
    ]
    for d in sorted(report.detections, key=lambda d: (d.readiness == "ready", d.id)):
        fp = "" if d.false_positives_per_day is None else str(d.false_positives_per_day)
        out.append(
            f"| `{d.id}` | {READINESS_ICON.get(d.readiness, '')} {d.readiness} | {d.fired_rows}"
            f" | {len(d.users)} | {fp} | {_cell('; '.join(d.missing)) or '—'} |"
        )
    if drift is not None:
        out += ["", f"**Since the previous run:** {_cell(drift.get('summary', ''))}"]
        changes = drift.get("changes", [])
        for change in changes if isinstance(changes, list) else []:
            if isinstance(change, dict) and change.get("kind") != "added":
                out.append(f"- {change.get('severity')}: {_cell(change.get('message', ''))}")
    out += ["", "<sub>Generated by Jackal Test Fire. No user names or IP addresses included.</sub>"]
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("files", nargs="*", type=Path, help="exported log files")
    ap.add_argument("--workspace", metavar="ID", help="pull from this Log Analytics workspace id")
    ap.add_argument("--days", type=int, default=7, help="with --workspace: days to pull")
    ap.add_argument("--cloud", choices=list(log_analytics.CLOUDS), default="public")
    ap.add_argument("--table", choices=list(testfire.LOG_TABLES), help="force the table")
    ap.add_argument("--baseline", action="store_true", help="the window is known clean")
    ap.add_argument("--spray-users", type=int, default=5)
    ap.add_argument("--spray-window", type=int, default=15, help="minutes")
    ap.add_argument("--fatigue-prompts", type=int, default=5)
    ap.add_argument("--fatigue-window", type=int, default=10, help="minutes")
    ap.add_argument("--hosting-asns", default="", help="comma-separated ASN watchlist")
    ap.add_argument("--trusted", default="", help="comma-separated trusted CIDRs to suppress")
    ap.add_argument("--json", action="store_true", help="print the full report as JSON")
    ap.add_argument(
        "--fail-on",
        choices=["blind", "degraded", "firing", "regressed"],
        help="exit 1 if any detection is blind / not ready / firing, or (with --upload) if "
        "readiness regressed since the previous comparable run",
    )
    ap.add_argument("--upload", metavar="API_URL", help="also record the run in Jackal")
    ap.add_argument("--engagement", type=int, help="engagement id for --upload")
    ap.add_argument("--label", default="", help="label for the recorded run")
    ap.add_argument(
        "--allow-http",
        action="store_true",
        help="allow a plain http:// --upload URL; only for an in-cluster service address",
    )
    ap.add_argument(
        "--markdown",
        metavar="PATH",
        help="also append a Markdown report (no user names or IPs) to PATH, e.g. a PR comment "
        "file or $GITHUB_STEP_SUMMARY",
    )
    args = ap.parse_args(argv)
    token = os.environ.get("JACKAL_API_TOKEN", "")
    if bool(args.files) == bool(args.workspace):
        print("test fire: give exported files or --workspace, not both", file=sys.stderr)
        return 2
    if args.upload and (args.engagement is None or not token):
        print("test fire: --upload needs --engagement and JACKAL_API_TOKEN", file=sys.stderr)
        return 2
    if args.fail_on == "regressed" and not args.upload:
        print(
            "test fire: --fail-on regressed needs --upload (drift is kept by Jackal)",
            file=sys.stderr,
        )
        return 2
    try:
        tuning = testfire.Tuning(
            spray_users=args.spray_users,
            spray_window_minutes=args.spray_window,
            fatigue_prompts=args.fatigue_prompts,
            fatigue_window_minutes=args.fatigue_window,
            hosting_asns=[int(x) for x in _csv(args.hosting_asns)],
            trusted_networks=_csv(args.trusted),
        )
        body = _pull(args) if args.workspace else _bundle(args.files)
        report = testfire.run(body, table_hint=args.table, baseline=args.baseline, tuning=tuning)
    except (testfire.TestFireError, log_analytics.LogAnalyticsError, ValueError, OSError) as exc:
        print(f"test fire: {exc}", file=sys.stderr)
        return 2
    print(report.model_dump_json(indent=2) if args.json else render(report))
    drift: dict[str, object] | None = None
    if args.upload:
        params = {
            "table": args.table or "",
            "baseline": "true" if args.baseline else "",
            "label": args.label,
            "spray_users": str(args.spray_users),
            "spray_window_minutes": str(args.spray_window),
            "fatigue_prompts": str(args.fatigue_prompts),
            "fatigue_window_minutes": str(args.fatigue_window),
            "hosting_asns": args.hosting_asns,
            "trusted_networks": args.trusted,
        }
        try:
            recorded = upload(
                args.upload, args.engagement, body, params, token, allow_http=args.allow_http
            )
        except (RuntimeError, ValueError) as exc:
            print(f"test fire: {exc}", file=sys.stderr)
            return 3
        run = recorded.get("run", {})
        run_id = run.get("id") if isinstance(run, dict) else None
        print(
            f"recorded as Test Fire run #{run_id} in engagement {args.engagement}", file=sys.stderr
        )
        if args.fail_on == "regressed" or args.markdown:
            try:
                drift = fetch_drift(args.upload, args.engagement, token)
            except RuntimeError as exc:
                print(f"test fire: {exc}", file=sys.stderr)
                return 3
        if args.fail_on == "regressed" and drift is not None:
            print(f"drift: {drift.get('summary', '')}", file=sys.stderr)
            changes = drift.get("changes", [])
            for change in changes if isinstance(changes, list) else []:
                if isinstance(change, dict) and change.get("kind") != "added":
                    print(f"  {change.get('severity')}: {change.get('message')}", file=sys.stderr)
    if args.markdown:
        with open(args.markdown, "a", encoding="utf-8") as fh:
            fh.write(render_markdown(report, drift))
    if args.fail_on == "regressed" and drift is not None and drift.get("status") == "regressed":
        return 1
    if args.fail_on == "blind" and report.summary["blind"]:
        return 1
    if args.fail_on == "degraded" and (report.summary["blind"] or report.summary["degraded"]):
        return 1
    if args.fail_on == "firing" and report.summary["firing"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
