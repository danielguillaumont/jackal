#!/usr/bin/env python3
"""Stream audit chains to every configured SIEM sink.

    python scripts/stream_audit.py --once            # one pass, then exit (cron)
    python scripts/stream_audit.py --interval 15     # run as a worker

Each pass sends every sink whatever is pending since its cursor, in chain order, signed with the
sink's secret. A receiver that fails is retried with exponential backoff (up to an hour). Runs
next to the database, like the API; see docs/AUDIT_STREAMING.md.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from sqlmodel import Session  # noqa: E402

from app.core.db import get_engine  # noqa: E402
from app.modules.commission import streaming  # noqa: E402


def one_pass(session: Session, post: streaming.Poster = streaming.http_post) -> int:
    failed = 0
    for result in streaming.deliver_all(session, post):
        if result["status"] == "failed":
            failed += 1
        if result["sent"] or result["status"] == "failed":
            print(
                f"sink #{result['sink_id']}: sent {result['sent']}, {result['status']}"
                + (f" ({result['error']})" if result.get("error") else ""),
                flush=True,
            )
    return failed


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--once", action="store_true", help="one pass, then exit")
    mode.add_argument("--interval", type=float, help="seconds between passes")
    args = ap.parse_args(argv)
    engine = get_engine()
    while True:
        with Session(engine) as session:
            failed = one_pass(session)
        if args.once:
            return 1 if failed else 0
        time.sleep(max(1.0, args.interval))


if __name__ == "__main__":
    raise SystemExit(main())
