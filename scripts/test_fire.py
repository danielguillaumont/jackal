"""The Test Fire from the command line: run Jackal's identity detections on exported logs.

No server, no database, no network. Point it at one or more exports from your own tenant:

    python scripts/test_fire.py signins.json audits.json risk.json
    python scripts/test_fire.py signins.csv --spray-users 20 --trusted 10.0.0.0/8,192.0.2.10/32
    python scripts/test_fire.py clean-week.json --baseline          # every fire is a false positive
    python scripts/test_fire.py export.json --json > report.json    # machine-readable
    python scripts/test_fire.py export.json --fail-on blind   # CI: fail if a detection is blind

Accepted: Microsoft Graph JSON (signIns, directoryAudits, riskDetections), Log Analytics / Sentinel
JSON, NDJSON or CSV, the Entra admin center sign-in CSV download, the Okta System Log
(/api/v1/logs) and Google Workspace Admin SDK Reports (login, admin, user_accounts, token).

Exit codes: 0 ok · 1 --fail-on condition met · 2 the input could not be read.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND_DIR))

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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("files", nargs="+", type=Path, help="exported log files")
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
        choices=["blind", "degraded", "firing"],
        help="exit 1 if any detection is blind / not ready / firing",
    )
    args = ap.parse_args(argv)
    try:
        tuning = testfire.Tuning(
            spray_users=args.spray_users,
            spray_window_minutes=args.spray_window,
            fatigue_prompts=args.fatigue_prompts,
            fatigue_window_minutes=args.fatigue_window,
            hosting_asns=[int(x) for x in _csv(args.hosting_asns)],
            trusted_networks=_csv(args.trusted),
        )
        report = testfire.run(
            _bundle(args.files), table_hint=args.table, baseline=args.baseline, tuning=tuning
        )
    except (testfire.TestFireError, ValueError, OSError) as exc:
        print(f"test fire: {exc}", file=sys.stderr)
        return 2
    print(report.model_dump_json(indent=2) if args.json else render(report))
    if args.fail_on == "blind" and report.summary["blind"]:
        return 1
    if args.fail_on == "degraded" and (report.summary["blind"] or report.summary["degraded"]):
        return 1
    if args.fail_on == "firing" and report.summary["firing"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
